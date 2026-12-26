import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_position_update115  # noqa: E402
import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402

MODS = (risk_position_update115, staking_admission_gate115, staking_listed_set115, staking_membership_request115, staking_snapshot_members115,)


class FakeMemory:
    def __init__(self):
        self.mem = {}

    def write(self, addr, count, value):
        for i in range(count):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    def read(self, addr, count):
        return int.from_bytes(bytes(self.mem.get(addr + i, 0)
                                    for i in range(count)), "little")


def dec(mod, raw):
    data = bytes(raw).ljust(16, b"\x90")
    return mod.decode(lambda va, n: data[va:va + n], 0)


def run(mod, raw, xmm):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


class LogicalPsTests(unittest.TestCase):
    def test_decode_and_execute(self):
        a = 0xFF00FF00FF00FF00FF00FF00FF00FF00
        b = 0x0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F0F
        cases = [(0x54, "andps", a & b),
                 (0x55, "andnps", (~a & ((1 << 128) - 1)) & b),
                 (0x56, "orps", a | b)]
        for mod in MODS:
            for opcode, op, expected in cases:
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x0F, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)
                    m = run(mod, [0x0F, opcode, 0xC1], {0: a, 1: b})
                    self.assertEqual(m.xmm[0], expected)

    def test_unpckhps(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                ins = dec(mod, [0x0F, 0x15, 0xC1])
                self.assertEqual(ins.op, "unpckhps")
                a = (4 << 96) | (3 << 64) | (2 << 32) | 1
                b = (8 << 96) | (7 << 64) | (6 << 32) | 5
                m = run(mod, [0x0F, 0x15, 0xC1], {0: a, 1: b})
                self.assertEqual(m.xmm[0],
                                 (8 << 96) | (4 << 64) | (7 << 32) | 3)


if __name__ == "__main__":
    unittest.main()

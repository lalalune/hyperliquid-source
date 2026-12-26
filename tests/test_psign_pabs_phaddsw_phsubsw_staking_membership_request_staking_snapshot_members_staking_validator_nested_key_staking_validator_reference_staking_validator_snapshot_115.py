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
SKIP = {}
OPS = [(0x08, "psignb"), (0x09, "psignw"), (0x0A, "psignd"),
       (0x1C, "pabsb"), (0x1D, "pabsw"), (0x1E, "pabsd"),
       (0x03, "phaddsw"), (0x07, "phsubsw")]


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


def pack(lanes, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(lanes))


class PsignPabsPhaddswPhsubswTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for opcode, op in OPS:
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, [0x66, 0x0F, 0x38, opcode, 0xC1])
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, opcode, op, left, right, expected):
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op):
                m = run(mod, [0x66, 0x0F, 0x38, opcode, 0xC1],
                        {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_psign(self):
        self.check(0x08, "psignb",
                   pack([5, -5, 10, -10, -128, 7, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9], 1),
                   pack([-1, 0, 1, -2, -1, 3, -1, 0, 1, 1, -1, -1, 0, 2, -3, 1], 1),
                   pack([-5, 0, 10, 10, -128, 7, 0, 0, 2, 3, -4, -5, 0, 7, -8, 9], 1))
        self.check(0x09, "psignw",
                   pack([100, -200, -32768, 5, 6, 7, 8, 9], 2),
                   pack([-1, 1, -1, 0, 2, -2, 0, 1], 2),
                   pack([-100, -200, -32768, 0, 6, -7, 0, 9], 2))
        self.check(0x0A, "psignd",
                   pack([1000, -2000, -2147483648, 5], 4),
                   pack([1, -1, -1, 0], 4),
                   pack([1000, 2000, -2147483648, 0], 4))

    def test_pabs(self):
        self.check(0x1C, "pabsb", 0,
                   pack([-128, -5, 0, 7, 1, -1, 127, -127, 2, -2, 3, -3, 4, -4, 5, -5], 1),
                   pack([-128, 5, 0, 7, 1, 1, 127, 127, 2, 2, 3, 3, 4, 4, 5, 5], 1))
        self.check(0x1D, "pabsw", 0,
                   pack([-32768, -5, 0, 7, 100, -100, 32767, -32767], 2),
                   pack([-32768, 5, 0, 7, 100, 100, 32767, 32767], 2))
        self.check(0x1E, "pabsd", 0,
                   pack([-2147483648, -3, 0, 9], 4),
                   pack([-2147483648, 3, 0, 9], 4))

    def test_phaddsw_phsubsw(self):
        left = pack([32767, 1, -32768, -1, 100, 200, -100, 50], 2)
        right = pack([30000, 30000, -30000, -30000, 1, 2, 3, 4], 2)
        self.check(0x03, "phaddsw", left, right,
                   pack([32767, -32768, 300, -50, 32767, -32768, 3, 7], 2))
        left = pack([32767, -1, -32768, 1, 10, 20, 20, 10], 2)
        right = pack([0, -32768, 5, 5, -5, 5, 100, -100], 2)
        self.check(0x07, "phsubsw", left, right,
                   pack([32767, -32768, -10, 10, 32767, 0, -10, 200], 2))

if __name__ == "__main__":
    unittest.main()

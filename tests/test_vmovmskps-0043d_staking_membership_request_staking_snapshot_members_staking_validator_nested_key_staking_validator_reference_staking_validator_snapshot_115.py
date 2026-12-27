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


def run(mod, raw, xmm, regs=None, mem=None):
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
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# vmovmskps eax, xmm1 / vmovmskpd eax, xmm1 (VEX.128)
PS = [0xC5, 0xF8, 0x50, 0xC1]
PD = [0xC5, 0xF9, 0x50, 0xC1]
# vmovmskps r11d, xmm10 / vmovmskpd r11d, xmm10 (three-byte VEX)
PS_HIGH = [0xC4, 0x41, 0x78, 0x50, 0xDA]
PD_HIGH = [0xC4, 0x41, 0x79, 0x50, 0xDA]
# VEX.W = 1 and VEX.X = 0 forms (ignored by hardware)
PS_W1 = [0xC4, 0xE1, 0xF8, 0x50, 0xC1]
PS_X0 = [0xC4, 0xA1, 0x78, 0x50, 0xC1]


def ps_value(lanes):
    return sum(lane << (32 * index) for index, lane in enumerate(lanes))


def pd_value(lanes):
    return sum(lane << (64 * index) for index, lane in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, PS)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovmskps", ("r", 0), ("x", 1), 4, 4))
                row = dec(mod, PD)
                self.assertEqual((row.op, row.a, row.b, row.size, row.width),
                                 ("vmovmskpd", ("r", 0), ("x", 1), 4, 4))
                row = dec(mod, PS_HIGH)
                self.assertEqual((row.op, row.a, row.b, row.size),
                                 ("vmovmskps", ("r", 11), ("x", 10), 5))
                row = dec(mod, PD_HIGH)
                self.assertEqual((row.op, row.a, row.b),
                                 ("vmovmskpd", ("r", 11), ("x", 10)))
                for raw in (PS_W1, PS_X0):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b),
                                     ("vmovmskps", ("r", 0), ("x", 1)))
                # VEX.L = 1 (256-bit form, native-valid but
                # unmodelled), VEX.vvvv != 1111, pp = 10/11,
                # m-mmmm 00/0F38, memory source, another
                # opcode, legacy prefix or REX before VEX,
                # and the (nonexistent) EVEX form
                for raw in ([0xC5, 0xFC, 0x50, 0xC1],
                            [0xC5, 0xFD, 0x50, 0xC1],
                            [0xC5, 0xF0, 0x50, 0xC1],
                            [0xC5, 0xFA, 0x50, 0xC1],
                            [0xC5, 0xFB, 0x50, 0xC1],
                            [0xC4, 0xE0, 0x78, 0x50, 0xC1],
                            [0xC4, 0xE2, 0x78, 0x50, 0xC1],
                            [0xC5, 0xF8, 0x50, 0x01],
                            [0xC5, 0xF8, 0x51, 0xC1],
                            [0x66, 0xC5, 0xF8, 0x50, 0xC1],
                            [0xF3, 0xC5, 0xF8, 0x50, 0xC1],
                            [0x48, 0xC5, 0xF8, 0x50, 0xC1],
                            [0x62, 0xF1, 0x7C, 0x08, 0x50, 0xC1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # Native vectors; destination preset all-ones so
        # upper-bit zeroing is checked too
        ps_cases = [([0x80000000, 0, 0x80000000, 0x7FFFFFFF], 5),
                    ([0xFFFFFFFF, 0x80000001, 0x80000000, 0x80000000], 15),
                    ([0, 0x7FFFFFFF, 1, 0x7F800000], 0),
                    ([0, 0x80000000, 0, 0], 2),
                    ([0, 0, 0, 0x80000000], 8)]
        pd_cases = [([0x8000000000000000, 0x7FFFFFFFFFFFFFFF], 1),
                    ([0, 0x8000000000000000], 2),
                    ([0xFFFFFFFFFFFFFFFF, 0x8000000000000000], 3),
                    ([0, 0x7FFFFFFFFFFFFFFF], 0)]
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                for lanes, want in ps_cases:
                    m = run(mod, PS, {1: ps_value(lanes)},
                            {0: (1 << 64) - 1})
                    self.assertEqual(m.regs[0], want, lanes)
                for lanes, want in pd_cases:
                    m = run(mod, PD, {1: pd_value(lanes)},
                            {0: (1 << 64) - 1})
                    self.assertEqual(m.regs[0], want, lanes)
                m = run(mod, PS_HIGH,
                        {10: ps_value([0x80000000, 0, 0x80000000,
                                       0x7FFFFFFF])},
                        {11: (1 << 64) - 1})
                self.assertEqual(m.regs[11], 5)
                m = run(mod, PD_HIGH,
                        {10: pd_value([0, 0x8000000000000000])})
                self.assertEqual(m.regs[11], 2)


if __name__ == "__main__":
    unittest.main()

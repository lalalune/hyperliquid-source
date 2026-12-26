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
ENC = {
    "pblendvb": [0x66, 0x0F, 0x38, 0x10, 0xC1],
    "blendvps": [0x66, 0x0F, 0x38, 0x14, 0xC1],
    "blendvpd": [0x66, 0x0F, 0x38, 0x15, 0xC1],
    "pclmulqdq": [0x66, 0x0F, 0x3A, 0x44, 0xC1, 0x00],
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


def pack(vals, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(vals))


class BlendvPclmulqdqTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def test_blends(self):
        dest = pack(list(range(16)), 1)
        src = pack([100 + i for i in range(16)], 1)
        mask = pack([0x80 if i % 2 else 0x00 for i in range(16)], 1)
        expected = pack([100 + i if i % 2 else i for i in range(16)], 1)
        for mod in self.active("pblendvb"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x38, 0x10, 0xD1],
                        {0: mask, 2: dest, 1: src})
                self.assertEqual(m.xmm[2], expected)
        dest4 = pack([1, 2, 3, 4], 4)
        src4 = pack([10, 20, 30, 40], 4)
        mask4 = pack([0x80000000, 0, 0xFFFFFFFF, 0x7FFFFFFF], 4)
        for mod in self.active("blendvps"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x38, 0x14, 0xD1],
                        {0: mask4, 2: dest4, 1: src4})
                self.assertEqual(m.xmm[2], pack([10, 2, 30, 4], 4))
        dest8 = pack([1, 2], 8)
        src8 = pack([10, 20], 8)
        mask8 = pack([0, 0x8000000000000000], 8)
        for mod in self.active("blendvpd"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, [0x66, 0x0F, 0x38, 0x15, 0xD1],
                        {0: mask8, 2: dest8, 1: src8})
                self.assertEqual(m.xmm[2], pack([1, 20], 8))

    def test_pclmulqdq(self):
        # imm8 bit 0 selects the destination quadword, bit 4 the
        # source quadword; 0b1011 x 0b1101 carry-less = 0b1111111.
        dest = pack([0b1011, 0b10], 8)
        src = pack([0b1101, 0b100], 8)
        cases = {0x00: 0b1111111, 0x01: 0b11010, 0x10: 0b101100,
                  0x11: 0b1000}
        for mod in self.active("pclmulqdq"):
            for imm, expected in cases.items():
                with self.subTest(mod=mod.__name__, imm=imm):
                    m = run(mod, [0x66, 0x0F, 0x3A, 0x44, 0xC1, imm],
                            {0: dest, 1: src})
                    self.assertEqual(m.xmm[0], expected)

if __name__ == "__main__":
    unittest.main()

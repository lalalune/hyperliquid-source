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
    "ptest": [0x66, 0x0F, 0x38, 0x17, 0xC1],
    "pmuldq": [0x66, 0x0F, 0x38, 0x28, 0xC1],
    "pcmpeqq": [0x66, 0x0F, 0x38, 0x29, 0xC1],
    "packusdw": [0x66, 0x0F, 0x38, 0x2B, 0xC1],
    "pminsb": [0x66, 0x0F, 0x38, 0x38, 0xC1],
    "pminsd": [0x66, 0x0F, 0x38, 0x39, 0xC1],
    "pminuw": [0x66, 0x0F, 0x38, 0x3A, 0xC1],
    "pminud": [0x66, 0x0F, 0x38, 0x3B, 0xC1],
    "pmaxsb": [0x66, 0x0F, 0x38, 0x3C, 0xC1],
    "pmaxsd": [0x66, 0x0F, 0x38, 0x3D, 0xC1],
    "pmaxuw": [0x66, 0x0F, 0x38, 0x3E, 0xC1],
    "pmaxud": [0x66, 0x0F, 0x38, 0x3F, 0xC1],
    "pmulld": [0x66, 0x0F, 0x38, 0x40, 0xC1],
    "phminposuw": [0x66, 0x0F, 0x38, 0x41, 0xC1],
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
    machine.cf = machine.zf = machine.sf = machine.of = True
    machine.pf = machine.af = True
    for index, value in xmm.items():
        machine.xmm[index] = value
    machine.step(dec(mod, raw))
    return machine


def pack(vals, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
               for i, v in enumerate(vals))


class Sse41IntegerTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)

    def check(self, op, left, right, expected):
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op):
                m = run(mod, ENC[op], {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_ptest(self):
        for mod in self.active("ptest"):
            with self.subTest(mod=mod.__name__):
                m = run(mod, ENC["ptest"], {0: 0xF0, 1: 0x0F})
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)
                self.assertFalse(m.of or m.sf or m.af or m.pf)
                m = run(mod, ENC["ptest"], {0: 0xFF, 1: 0x0F})
                self.assertFalse(m.zf)
                self.assertTrue(m.cf)

    def test_multiply_compare_pack(self):
        self.check("pmuldq", pack([-3, 0, 5, 0], 4),
                   pack([7, 0, -2, 0], 4), pack([-21, -10], 8))
        self.check("pcmpeqq", pack([5, 6], 8), pack([5, 7], 8),
                   pack([-1, 0], 8))
        self.check("packusdw", pack([-1, 10, 70000, 0xFFFF], 4),
                   pack([3, -5, 0x10000, 42], 4),
                   pack([0, 10, 0xFFFF, 0xFFFF, 3, 0, 0xFFFF, 42], 2))
        self.check("pmulld", pack([-3, 65536, 5, -1], 4),
                   pack([7, 65536, -2, -1], 4),
                   pack([-21, 0, -10, 1], 4))
        self.check("phminposuw", 0,
                   pack([9, 3, 7, 3, 8, 2, 5, 4], 2), 2 | (5 << 16))

    def test_min_max(self):
        self.check("pminsb", pack([-1, 5] + [0] * 14, 1),
                   pack([1, -5] + [0] * 14, 1),
                   pack([-1, -5] + [0] * 14, 1))
        self.check("pmaxsb", pack([-1, 5] + [0] * 14, 1),
                   pack([1, -5] + [0] * 14, 1),
                   pack([1, 5] + [0] * 14, 1))
        self.check("pminsd", pack([-1, 5, 0, 0], 4),
                   pack([1, -5, 0, 0], 4), pack([-1, -5, 0, 0], 4))
        self.check("pmaxsd", pack([-1, 5, 0, 0], 4),
                   pack([1, -5, 0, 0], 4), pack([1, 5, 0, 0], 4))
        self.check("pminuw", pack([0xFFFF, 5] + [0] * 6, 2),
                   pack([1, 0xFFFF] + [0] * 6, 2),
                   pack([1, 5] + [0] * 6, 2))
        self.check("pmaxuw", pack([0xFFFF, 5] + [0] * 6, 2),
                   pack([1, 0xFFFF] + [0] * 6, 2),
                   pack([0xFFFF, 0xFFFF] + [0] * 6, 2))
        self.check("pminud", pack([0xFFFFFFFF, 5, 0, 0], 4),
                   pack([1, 0xFFFFFFFF, 0, 0], 4),
                   pack([1, 5, 0, 0], 4))
        self.check("pmaxud", pack([0xFFFFFFFF, 5, 0, 0], 4),
                   pack([1, 0xFFFFFFFF, 0, 0], 4),
                   pack([0xFFFFFFFF, 0xFFFFFFFF, 0, 0], 4))

if __name__ == "__main__":
    unittest.main()

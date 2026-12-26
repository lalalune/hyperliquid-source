import pathlib
import struct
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
    "roundps": [0x66, 0x0F, 0x3A, 0x08, 0xC1, 0x00],
    "roundpd": [0x66, 0x0F, 0x3A, 0x09, 0xC1, 0x00],
    "roundss": [0x66, 0x0F, 0x3A, 0x0A, 0xC1, 0x00],
    "roundsd": [0x66, 0x0F, 0x3A, 0x0B, 0xC1, 0x00],
    "blendps": [0x66, 0x0F, 0x3A, 0x0C, 0xC1, 0x05],
    "blendpd": [0x66, 0x0F, 0x3A, 0x0D, 0xC1, 0x01],
    "pblendw": [0x66, 0x0F, 0x3A, 0x0E, 0xC1, 0xAA],
    "palignr": [0x66, 0x0F, 0x3A, 0x0F, 0xC1, 0x04],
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


def f32(vals):
    return pack([struct.unpack("<I", struct.pack("<f", v))[0] for v in vals], 4)


def f64(vals):
    return pack([struct.unpack("<Q", struct.pack("<d", v))[0] for v in vals], 8)


class RoundBlendPalignrTests(unittest.TestCase):
    def active(self, op):
        return [m for m in MODS if op not in SKIP.get(m.__name__, [])]

    def test_decode(self):
        for op, raw in ENC.items():
            for mod in self.active(op):
                with self.subTest(mod=mod.__name__, op=op):
                    ins = dec(mod, raw)
                    self.assertEqual(ins.op, op)
                    self.assertEqual(ins.width, 16)
                    self.assertEqual(ins.target, raw[-1])

    def check(self, op, left, right, expected, imm=None):
        raw = list(ENC[op])
        if imm is not None:
            raw[-1] = imm
        for mod in self.active(op):
            with self.subTest(mod=mod.__name__, op=op, imm=raw[-1]):
                m = run(mod, raw, {0: left, 1: right})
                self.assertEqual(m.xmm[0], expected)

    def test_round(self):
        src = f32([1.5, 2.5, -1.5, 3.25])
        self.check("roundps", 0, src, f32([2.0, 2.0, -2.0, 3.0]), imm=0)
        self.check("roundps", 0, src, f32([1.0, 2.0, -2.0, 3.0]), imm=1)
        self.check("roundps", 0, src, f32([2.0, 3.0, -1.0, 4.0]), imm=2)
        self.check("roundps", 0, src, f32([1.0, 2.0, -1.0, 3.0]), imm=3)
        srcd = f64([1.5, -2.75])
        self.check("roundpd", 0, srcd, f64([2.0, -3.0]), imm=0)
        self.check("roundpd", 0, srcd, f64([1.0, -3.0]), imm=1)
        dest = f32([9.0, 8.0, 7.0, 6.0])
        self.check("roundss", dest, f32([1.5, 0, 0, 0]),
                   f32([2.0, 8.0, 7.0, 6.0]), imm=0)
        destd = f64([9.0, 8.0])
        self.check("roundsd", destd, f64([-1.5, 0]),
                   f64([-1.0, 8.0]), imm=3)

    def test_blend_palignr(self):
        dest = pack([1, 2, 3, 4], 4)
        src = pack([10, 20, 30, 40], 4)
        self.check("blendps", dest, src, pack([10, 2, 30, 4], 4), imm=0x05)
        self.check("blendpd", pack([1, 2], 8), pack([10, 20], 8),
                   pack([10, 2], 8), imm=0x01)
        self.check("pblendw", pack(list(range(8)), 2),
                   pack([100 + i for i in range(8)], 2),
                   pack([0, 101, 2, 103, 4, 105, 6, 107], 2), imm=0xAA)
        destb = pack(list(range(16, 32)), 1)
        srcb = pack(list(range(16)), 1)
        self.check("palignr", destb, srcb,
                   pack(list(range(4, 16)) + [16, 17, 18, 19], 1), imm=4)
        self.check("palignr", destb, srcb, destb, imm=16)
        self.check("palignr", destb, srcb, 0, imm=32)

if __name__ == "__main__":
    unittest.main()

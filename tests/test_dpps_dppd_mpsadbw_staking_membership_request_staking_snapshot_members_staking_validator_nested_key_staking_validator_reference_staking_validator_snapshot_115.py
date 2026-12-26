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
    "dpps": [0x66, 0x0F, 0x3A, 0x40, 0xC1, 0xF5],
    "dppd": [0x66, 0x0F, 0x3A, 0x41, 0xC1, 0x31],
    "mpsadbw": [0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x05],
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


class DotProductTests(unittest.TestCase):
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

    def test_dpps_dppd(self):
        dest = f32([1.0, 2.0, 3.0, 4.0])
        src = f32([10.0, 20.0, 30.0, 40.0])
        self.check("dpps", dest, src, f32([300.0, 0.0, 300.0, 0.0]), imm=0xF5)
        self.check("dpps", dest, src, f32([100.0, 100.0, 100.0, 100.0]), imm=0x5F)
        self.check("dpps", dest, src, f32([0.0, 0.0, 0.0, 0.0]), imm=0x0F)
        destd = f64([1.5, 2.0])
        srcd = f64([4.0, 0.5])
        self.check("dppd", destd, srcd, f64([7.0, 0.0]), imm=0x31)
        self.check("dppd", destd, srcd, f64([0.0, 1.0]), imm=0x22)

    def test_mpsadbw(self):
        dest = pack([i * 3 for i in range(16)], 1)
        src = pack([100 + i * 5 for i in range(16)], 1)
        self.check("mpsadbw", dest, src,
                   pack([412, 400, 388, 376, 364, 352, 340, 328], 2), imm=0)
        self.check("mpsadbw", dest, src,
                   pack([444, 432, 420, 408, 396, 384, 372, 360], 2), imm=5)
        self.check("mpsadbw", dest, src,
                   pack([604, 592, 580, 568, 556, 544, 532, 520], 2), imm=7)

if __name__ == "__main__":
    unittest.main()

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
    "haddpd": [0x66, 0x0F, 0x7C, 0xC1],
    "haddps": [0xF2, 0x0F, 0x7C, 0xC1],
    "addsubpd": [0x66, 0x0F, 0xD0, 0xC1],
    "addsubps": [0xF2, 0x0F, 0xD0, 0xC1],
    "pmaddubsw": [0x66, 0x0F, 0x38, 0x04, 0xC1],
    "pshufb": [0x66, 0x0F, 0x38, 0x00, 0xC1],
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


def pack_d(vals):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(vals))


def pack_f(vals):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(vals))


def pack_b(vals):
    return sum((v & 0xFF) << (8 * i) for i, v in enumerate(vals))


def pack_w(vals):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(vals))


class HaddAddsubPmaddubswPshufbTests(unittest.TestCase):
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

    def test_haddpd_addsubpd(self):
        self.check("haddpd", pack_d([1.5, 2.5]), pack_d([10.0, 20.0]),
                   pack_d([4.0, 30.0]))
        self.check("addsubpd", pack_d([10.0, 20.0]), pack_d([1.0, 2.0]),
                   pack_d([9.0, 22.0]))

    def test_haddps_addsubps(self):
        self.check("haddps", pack_f([1, 2, 3, 4]), pack_f([10, 20, 30, 40]),
                   pack_f([3, 7, 30, 70]))
        self.check("addsubps", pack_f([10, 20, 30, 40]), pack_f([1, 2, 3, 4]),
                   pack_f([9, 22, 27, 44]))

    def test_pmaddubsw(self):
        left = pack_b([255, 2, 10, 10, 0, 5, 255, 255,
                       255, 255, 1, 1, 100, 0, 3, 4])
        right = pack_b([-1, 100, -128, -128, 127, 127, 127, 127,
                        -128, -128, -5, 5, 2, 99, -10, 10])
        self.check("pmaddubsw", left, right,
                   pack_w([-55, -2560, 635, 32767,
                           -32768, 0, 200, 10]))

    def test_pshufb(self):
        left = pack_b([100 + i for i in range(16)])
        right = pack_b([15, 0, 0x80, 0x8F, 1, 14, 2, 13,
                        3, 12, 4, 11, 5, 10, 0xFF, 7])
        self.check("pshufb", left, right,
                   pack_b([115, 100, 0, 0, 101, 114, 102, 113,
                           103, 112, 104, 111, 105, 110, 0, 107]))

if __name__ == "__main__":
    unittest.main()

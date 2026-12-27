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


CASES = {"vcvtqq2pd": [0x62, 0xF1, 0xFE, 0x08, 0xE6, 0xCB],
         "vcvtqq2ps": [0x62, 0xF1, 0xFC, 0x08, 0x5B, 0xCB]}


def pack64(lanes):
    return sum((v & ((1 << 64) - 1)) << (64 * i)
               for i, v in enumerate(lanes))


def f32(lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def f64(lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), None))
            with self.subTest(mod=mod.__name__):
                for raw in ([0x62, 0xF1, 0xFE, 0x08, 0xE6, 0x48, 0x01],
                            [0x62, 0xF1, 0xFC, 0x08, 0x5B, 0x48, 0x01]):
                    row = dec(mod, raw)
                    self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF1, 0xFE, 0x09, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x28, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x08, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xFD, 0x08, 0x5B, 0xCB],
                            [0x62, 0xF1, 0xFE, 0x08, 0x5B, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x08, 0xE6, 0xCB],
                            [0x62, 0xF1, 0xEE, 0x08, 0xE6, 0xCB],
                            [0x62, 0xF2, 0xFE, 0x08, 0xE6, 0xCB],
                            [0x62, 0x61, 0xFE, 0x08, 0xE6, 0xCB],
                            [0x62, 0x91, 0xFE, 0x08, 0xE6, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        big = -(1 << 63) + 1
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vcvtqq2pd"):
                m = run(mod, CASES["vcvtqq2pd"], {3: pack64([big, -1])})
                self.assertEqual(m.xmm[1],
                                 f64([-9223372036854775808.0, -1.0]))
                m = run(mod, CASES["vcvtqq2pd"], {3: pack64([3, -2])})
                self.assertEqual(m.xmm[1], f64([3.0, -2.0]))
                m = run(mod, CASES["vcvtqq2pd"], {3: pack64([0, 1])})
                self.assertEqual(m.xmm[1], f64([0.0, 1.0]))
            with self.subTest(mod=mod.__name__, op="vcvtqq2ps"):
                m = run(mod, CASES["vcvtqq2ps"], {3: pack64([big, -1])})
                self.assertEqual(m.xmm[1], 0xBF800000DF000000)
                m = run(mod, CASES["vcvtqq2ps"], {3: pack64([3, -2])})
                self.assertEqual(m.xmm[1], f32([3.0, -2.0]))
                # round-to-nearest-even at 2^24
                m = run(mod, CASES["vcvtqq2ps"],
                        {3: pack64([16777217, 16777219])})
                self.assertEqual(m.xmm[1],
                                 f32([16777216.0, 16777220.0]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF1, 0xFE, 0x08, 0xE6, 0x48, 0x01],
                        {}, {0: 0x1000}, {0x1010: pack64([5, -6])})
                self.assertEqual(m.xmm[1], f64([5.0, -6.0]))
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x5B, 0x48, 0x01],
                        {}, {0: 0x1000}, {0x1010: pack64([5, -6])})
                self.assertEqual(m.xmm[1], f32([5.0, -6.0]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x5B, 0xC9],
                        {1: pack64([9, -10])})
                self.assertEqual(m.xmm[1], f32([9.0, -10.0]))


if __name__ == "__main__":
    unittest.main()

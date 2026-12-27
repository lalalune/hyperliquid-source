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


CASES = {"vcvtpd2udq": [0x62, 0xF1, 0xFC, 0x08, 0x79, 0xCB],
         "vcvtps2udq": [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xCB]}


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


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
                row = dec(mod, [0x62, 0xF1, 0xFC, 0x08, 0x79, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                row = dec(mod, [0x62, 0xF1, 0x7C, 0x08, 0x79, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF1, 0xFC, 0x09, 0x79, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x28, 0x79, 0xCB],
                            [0x62, 0xF1, 0xFC, 0x48, 0x79, 0xCB],
                            [0x62, 0xF1, 0xFB, 0x08, 0x79, 0xCB],
                            [0x62, 0xF1, 0xF4, 0x08, 0x79, 0xCB],
                            [0x62, 0xF2, 0xFC, 0x08, 0x79, 0xCB],
                            [0x62, 0x61, 0xFC, 0x08, 0x79, 0xCB],
                            [0x62, 0x91, 0xFC, 0x08, 0x79, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        nan, inf = float("nan"), float("inf")
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vcvtpd2udq"):
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: f64([1.5, 2.5])})
                self.assertEqual(m.xmm[1], pack(32, [2, 2, 0, 0]))
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: f64([3.5, -0.5])})
                self.assertEqual(m.xmm[1], pack(32, [4, 0, 0, 0]))
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: f64([nan, -0.6])})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0xFFFFFFFF, 0xFFFFFFFF, 0, 0]))
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: f64([inf, 2147483648.0])})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0xFFFFFFFF, 0x80000000, 0, 0]))
                m = run(mod, CASES["vcvtpd2udq"],
                        {3: f64([4294967295.0, -0.4])})
                self.assertEqual(m.xmm[1],
                                 pack(32, [0xFFFFFFFF, 0, 0, 0]))
            with self.subTest(mod=mod.__name__, op="vcvtps2udq"):
                m = run(mod, CASES["vcvtps2udq"],
                        {3: f32([0.0, 1.5, 2.5, 3.5])})
                self.assertEqual(m.xmm[1], pack(32, [0, 2, 2, 4]))
                m = run(mod, CASES["vcvtps2udq"],
                        {3: f32([-0.4, -0.6, nan, inf])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF]))
                m = run(mod, CASES["vcvtps2udq"],
                        {3: f32([4294967296.0, 2147483648.0,
                                 -1.0, 0.5])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0xFFFFFFFF, 0x80000000, 0xFFFFFFFF, 0]))
            with self.subTest(mod=mod.__name__, op="mem-pd"):
                m = run(mod, [0x62, 0xF1, 0xFC, 0x08, 0x79, 0x48, 0x01],
                        {}, {0: 0x1000}, {0x1010: f64([6.5, 7.5])})
                self.assertEqual(m.xmm[1], pack(32, [6, 8, 0, 0]))
            with self.subTest(mod=mod.__name__, op="mem-ps"):
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x79, 0x48, 0x01],
                        {}, {0: 0x1000}, {0x1010: f32([5.0, 6.0, 7.0, 8.0])})
                self.assertEqual(m.xmm[1], pack(32, [5, 6, 7, 8]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x7C, 0x08, 0x79, 0xC9],
                        {1: f32([9.5, 10.5, 11.5, 12.5])})
                self.assertEqual(m.xmm[1], pack(32, [10, 10, 12, 12]))


if __name__ == "__main__":
    unittest.main()

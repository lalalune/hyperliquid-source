import math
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


CASES = {"vrcp28ss": [0x62, 0xF2, 0x6D, 0x08, 0xCB, 0xCB],
         "vrcp28sd": [0x62, 0xF2, 0xED, 0x08, 0xCB, 0xCB],
         "vrsqrt28ss": [0x62, 0xF2, 0x6D, 0x08, 0xCD, 0xCB],
         "vrsqrt28sd": [0x62, 0xF2, 0xED, 0x08, 0xCD, 0xCB]}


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
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCB, 0x48, 0x10])
                self.assertEqual((row.b[0], row.b[4]), ("m", 64))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0xCB, 0x48, 0x08])
                self.assertEqual((row.b[0], row.b[4]), ("m", 64))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0xCB, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0xCB, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0xCB, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0xCB, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0xCB, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vrcp28ss"):
                m = run(mod, CASES["vrcp28ss"],
                        {2: f32([9.0, 7.0, 8.0, 9.0]),
                         3: f32([4.0, 0.0, 0.0, 0.0])})
                self.assertEqual(m.xmm[1], f32([0.25, 7.0, 8.0, 9.0]))
                for src, want in [(0.0, inf), (-0.0, -inf),
                                  (inf, 0.0), (-inf, -0.0),
                                  (-2.0, -0.5)]:
                    m = run(mod, CASES["vrcp28ss"],
                            {2: f32([9.0, 7.0, 8.0, 9.0]),
                             3: f32([src, 0.0, 0.0, 0.0])})
                    self.assertEqual(m.xmm[1],
                                     f32([want, 7.0, 8.0, 9.0]))
                m = run(mod, CASES["vrcp28ss"],
                        {2: 0, 3: 0x7F812345})
                self.assertEqual(m.xmm[1], 0x7FC12345)
            with self.subTest(mod=mod.__name__, op="vrcp28sd"):
                m = run(mod, CASES["vrcp28sd"],
                        {2: f64([9.0, 7.0]), 3: f64([4.0, 0.0])})
                self.assertEqual(m.xmm[1], f64([0.25, 7.0]))
                m = run(mod, CASES["vrcp28sd"],
                        {2: f64([9.0, 7.0]), 3: f64([3.0, 0.0])})
                self.assertEqual(m.xmm[1], f64([1.0 / 3.0, 7.0]))
            with self.subTest(mod=mod.__name__, op="vrsqrt28ss"):
                m = run(mod, CASES["vrsqrt28ss"],
                        {2: f32([9.0, 7.0, 8.0, 9.0]),
                         3: f32([4.0, 0.0, 0.0, 0.0])})
                self.assertEqual(m.xmm[1], f32([0.5, 7.0, 8.0, 9.0]))
                m = run(mod, CASES["vrsqrt28ss"],
                        {2: 0, 3: f32([-4.0, 0.0, 0.0, 0.0])})
                self.assertEqual(m.xmm[1], 0xFFC00000)
                m = run(mod, CASES["vrsqrt28ss"],
                        {2: 0, 3: f32([2.0, 0.0, 0.0, 0.0])})
                got = struct.unpack(
                    "<f", struct.pack("<I", m.xmm[1] & 0xFFFFFFFF))[0]
                self.assertAlmostEqual(got, 1.0 / math.sqrt(2.0),
                                       places=7)
            with self.subTest(mod=mod.__name__, op="vrsqrt28sd"):
                m = run(mod, CASES["vrsqrt28sd"],
                        {2: f64([9.0, 7.0]), 3: f64([4.0, 0.0])})
                self.assertEqual(m.xmm[1], f64([0.5, 7.0]))
                m = run(mod, CASES["vrsqrt28sd"],
                        {2: 0, 3: f64([-1.0, 0.0])})
                self.assertEqual(m.xmm[1], 0xFFF8000000000000)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0xCB, 0x48, 0x10],
                        {2: f32([9.0, 7.0, 8.0, 9.0])},
                        {0: 0x1000}, {0x1040: f32([4.0])})
                self.assertEqual(m.xmm[1], f32([0.25, 7.0, 8.0, 9.0]))


if __name__ == "__main__":
    unittest.main()

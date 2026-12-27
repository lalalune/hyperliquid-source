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


CASES = {"vrsqrt14ps": [0x62, 0xF2, 0x7D, 0x08, 0x4E, 0xCB],
         "vrsqrt14pd": [0x62, 0xF2, 0xFD, 0x08, 0x4E, 0xCB],
         "vrsqrt14ss": [0x62, 0xF2, 0x6D, 0x08, 0x4F, 0xCB],
         "vrsqrt14sd": [0x62, 0xF2, 0xED, 0x08, 0x4F, 0xCB]}


def f32(lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def f64(lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(lanes))


def lanes32(value):
    return [struct.unpack("<f", struct.pack(
        "<I", (value >> (32 * i)) & 0xFFFFFFFF))[0]
        for i in range(4)]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 3)))
                    self.assertEqual(
                        row.cc, 2 if op.endswith(("ss", "sd"))
                        else None)
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x4E, 0x48, 0x04])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 64, None))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x4F, 0x48, 0x10])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", 64, 2))
                row = dec(mod, [0x62, 0xF2, 0xED, 0x08, 0x4F, 0x48, 0x08])
                self.assertEqual((row.b[0], row.b[4]), ("m", 64))
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x28, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x7D, 0x18, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x7E, 0x08, 0x4E, 0xCB],
                            [0x62, 0xF3, 0x7D, 0x08, 0x4E, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x08, 0x4E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        nan = float("nan")
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vrsqrt14ps"):
                m = run(mod, CASES["vrsqrt14ps"],
                        {3: f32([1.0, 4.0, 0.25, 0.0])})
                self.assertEqual(m.xmm[1],
                                 f32([1.0, 0.5, 2.0, inf]))
                m = run(mod, CASES["vrsqrt14ps"],
                        {3: f32([2.0, 16.0, 100.0, 1e-40])})
                got = lanes32(m.xmm[1])
                # Native approx lane 0 is 0.7070694; the
                # exact value must sit inside 2**-14
                # relative error of 1/sqrt(2).
                self.assertAlmostEqual(got[0], 0.70710678,
                                       delta=0.70710678 * 2 ** -13)
                self.assertEqual(got[1], 0.25)
                self.assertAlmostEqual(got[2], 0.1, delta=1e-7)
                self.assertAlmostEqual(got[3], 1e20,
                                       delta=1e20 * 2 ** -13)
                m = run(mod, CASES["vrsqrt14ps"],
                        {3: f32([-1.0, -0.0, inf, nan])})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 0xFFC00000)
                self.assertEqual(m.xmm[1] >> 32,
                                 f32([0, -inf, 0.0, nan]) >> 32)
            with self.subTest(mod=mod.__name__, op="vrsqrt14pd"):
                m = run(mod, CASES["vrsqrt14pd"],
                        {3: f64([1.0, 4.0])})
                self.assertEqual(m.xmm[1], f64([1.0, 0.5]))
                m = run(mod, CASES["vrsqrt14pd"],
                        {3: f64([-0.0, inf])})
                self.assertEqual(m.xmm[1], f64([-inf, 0.0]))
            with self.subTest(mod=mod.__name__, op="vrsqrt14ss"):
                upper = f32([0, 7.0, 8.0, 9.0])
                m = run(mod, CASES["vrsqrt14ss"],
                        {2: (upper & ~0xFFFFFFFF) | f32([1.5]),
                         3: f32([4.0, 9, 9, 9])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32([0.5]))
            with self.subTest(mod=mod.__name__, op="vrsqrt14sd"):
                upper = f64([0, 7.0])
                m = run(mod, CASES["vrsqrt14sd"],
                        {2: (upper & ~0xFFFFFFFFFFFFFFFF)
                            | f64([1.5]),
                         3: f64([4.0, 9])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFFFFFFFFFF)
                                 | f64([0.5]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x4E, 0x48, 0x04],
                        {}, {0: 0x1000},
                        {0x1040: f32([1.0, 4.0, 0.25, 0.0])})
                self.assertEqual(m.xmm[1],
                                 f32([1.0, 0.5, 2.0, inf]))


if __name__ == "__main__":
    unittest.main()

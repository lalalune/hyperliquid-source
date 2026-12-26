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


CASES = {"vfixupimmps": [0x62, 0xF3, 0x6D, 0x08, 0x54, 0xCB, 0x5A],
         "vfixupimmpd": [0x62, 0xF3, 0xED, 0x08, 0x54, 0xCB, 0x5A],
         "vfixupimmss": [0x62, 0xF3, 0x6D, 0x08, 0x55, 0xCB, 0x5A],
         "vfixupimmsd": [0x62, 0xF3, 0xED, 0x08, 0x55, 0xCB, 0x5A]}


def f32(lanes):
    return sum(struct.unpack("<I", struct.pack("<f", v))[0] << (32 * i)
               for i, v in enumerate(lanes))


def f64(lanes):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(lanes))


def bits32(lanes):
    return sum(v << (32 * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc, row.target),
                                     (("x", 1), ("x", 3), 2, 0x5A))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x54, 0x48, 0x04, 0])
                self.assertEqual((row.b[0], row.b[4]), ("m", 64))
                row = dec(mod, [0x62, 0xF3, 0x6D, 0x08, 0x55, 0x48, 0x04, 0])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                row = dec(mod, [0x62, 0xF3, 0xED, 0x08, 0x55, 0x48, 0x04, 0])
                self.assertEqual((row.b[0], row.b[4]), ("m", 32))
                for raw in ([0x62, 0xF3, 0x6D, 0x09, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x28, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6D, 0x18, 0x54, 0xCB, 0],
                            [0x62, 0xF3, 0x6E, 0x08, 0x54, 0xCB, 0],
                            [0x62, 0xF2, 0x6D, 0x08, 0x54, 0xCB, 0]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        table_ps = bits32([0x500, 0x500000, 0, 0xA0000000])
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vfixupimmps"):
                m = run(mod, CASES["vfixupimmps"],
                        {1: f32([10.0, 20.0, 30.0, 40.0]),
                         2: f32([0.0, inf, float("nan"), 2.5]),
                         3: table_ps})
                self.assertEqual(m.xmm[1], f32([inf, inf, 30.0, 1.0]))
                m = run(mod, CASES["vfixupimmps"],
                        {1: f32([10.0, 10.0, 10.0, 10.0]),
                         2: bits32([0x80000000, 0x7F812345,
                                    0x3F800000, 0xC0200000]),
                         3: bits32([0x300, 0x20, 0xB000, 0x9000000])})
                self.assertEqual(m.xmm[1], bits32(
                    [0xFFC00000, 0x7FC12345, 0x3F000000, 0xBF800000]))
            with self.subTest(mod=mod.__name__, op="vfixupimmpd"):
                m = run(mod, CASES["vfixupimmpd"],
                        {1: f64([10.0, 20.0]), 2: f64([0.0, 2.5]),
                         3: 0x500 | (0xA << (64 + 28))})
                self.assertEqual(m.xmm[1], f64([inf, 1.0]))
            with self.subTest(mod=mod.__name__, op="vfixupimmss"):
                m = run(mod, CASES["vfixupimmss"],
                        {1: f32([10.0, 20.0, 30.0, 40.0]),
                         2: f32([0.0, 7.0, 8.0, 9.0]),
                         3: bits32([0x500, 0, 0, 0])})
                self.assertEqual(m.xmm[1], f32([inf, 7.0, 8.0, 9.0]))
            with self.subTest(mod=mod.__name__, op="vfixupimmsd"):
                m = run(mod, CASES["vfixupimmsd"],
                        {1: f64([10.0, 20.0]), 2: f64([0.0, 9.0]),
                         3: 0x500})
                self.assertEqual(m.xmm[1], f64([inf, 9.0]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF3, 0x6D, 0x08, 0x54, 0x48, 0x04, 0],
                        {1: f32([10.0, 20.0, 30.0, 40.0]),
                         2: f32([0.0, inf, float("nan"), 2.5])},
                        {0: 0x1000}, {0x1040: table_ps})
                self.assertEqual(m.xmm[1], f32([inf, inf, 30.0, 1.0]))


if __name__ == "__main__":
    unittest.main()

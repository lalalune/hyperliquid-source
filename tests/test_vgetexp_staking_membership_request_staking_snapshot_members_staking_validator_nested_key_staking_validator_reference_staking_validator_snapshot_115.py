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


CASES = {"vgetexpps": [0x62, 0xF2, 0x7D, 0x08, 0x42, 0xCA],
         "vgetexppd": [0x62, 0xF2, 0xFD, 0x08, 0x42, 0xCA],
         "vgetexpss": [0x62, 0xF2, 0x6D, 0x08, 0x43, 0xCB],
         "vgetexpsd": [0x62, 0xF2, 0xED, 0x08, 0x43, 0xCB]}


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
                    if op in ("vgetexpss", "vgetexpsd"):
                        self.assertEqual((row.a, row.b, row.cc),
                                         (("x", 1), ("x", 3), 2))
                    else:
                        self.assertEqual((row.a, row.b, row.cc),
                                         (("x", 1), ("x", 2), None))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x42, 0x48, 0x04])
                self.assertEqual((row.b[0], row.b[4]), ("m", 64))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x43, 0x48, 0x04])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x28, 0x42, 0xCA],
                            [0x62, 0xF2, 0x7E, 0x08, 0x42, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x42, 0xCA],
                            [0x62, 0xF2, 0x6D, 0x08, 0x42, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        inf = float("inf")
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vgetexpps"):
                m = run(mod, CASES["vgetexpps"],
                        {2: f32([1.0, 2.0, 0.5, 10.5])})
                self.assertEqual(m.xmm[1], f32([0.0, 1.0, -1.0, 3.0]))
                m = run(mod, CASES["vgetexpps"],
                        {2: f32([0.0, -0.0, inf, -8.0]) | (1 << 96) & 0})
                self.assertEqual(m.xmm[1], f32([-inf, -inf, inf, 3.0]))
                m = run(mod, CASES["vgetexpps"], {2: 1})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, f32([-149.0]))
            with self.subTest(mod=mod.__name__, op="vgetexppd"):
                m = run(mod, CASES["vgetexppd"],
                        {2: f64([1000.5, 0.0])})
                self.assertEqual(m.xmm[1], f64([9.0, -inf]))
            with self.subTest(mod=mod.__name__, op="vgetexpss"):
                upper = f32([0, 7.0, 8.0, 9.0])
                m = run(mod, CASES["vgetexpss"],
                        {2: upper, 3: f32([10.5, 9, 9, 9])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFF) | f32([3.0]))
            with self.subTest(mod=mod.__name__, op="vgetexpsd"):
                upper = f64([0, 7.0])
                m = run(mod, CASES["vgetexpsd"],
                        {2: upper, 3: f64([-0.25, 9])})
                self.assertEqual(m.xmm[1],
                                 (upper & ~0xFFFFFFFFFFFFFFFF)
                                 | f64([-2.0]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x42, 0x48, 0x04],
                        {}, {0: 0x1000},
                        {0x1040: f32([1.0, 2.0, 0.5, 10.5])})
                self.assertEqual(m.xmm[1], f32([0.0, 1.0, -1.0, 3.0]))


if __name__ == "__main__":
    unittest.main()

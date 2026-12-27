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


CASES = {"vpmovusqd": [0x62, 0xF2, 0x7E, 0x08, 0x15, 0xD9],
         "vpmovusqw": [0x62, 0xF2, 0x7E, 0x08, 0x14, 0xD9],
         "vpmovusqb": [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xD9]}


def packq(lo, hi):
    return (lo & (1 << 64) - 1) | (hi & (1 << 64) - 1) << 64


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
            with self.subTest(mod=mod.__name__):
                for raw, disp in (
                        ([0x62, 0xF2, 0x7E, 0x08, 0x15, 0x58, 0x02], 16),
                        ([0x62, 0xF2, 0x7E, 0x08, 0x14, 0x58, 0x04], 16),
                        ([0x62, 0xF2, 0x7E, 0x08, 0x12, 0x58, 0x08], 16)):
                    row = dec(mod, raw)
                    self.assertEqual((row.a[0], row.a[4], row.b),
                                     ("m", disp, ("x", 3)))
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x15, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x88, 0x15, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x28, 0x15, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x18, 0x15, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x00, 0x15, 0xD9],
                            [0x62, 0xF2, 0xFE, 0x08, 0x15, 0xD9],
                            [0x62, 0xF2, 0x6E, 0x08, 0x15, 0xD9],
                            [0x62, 0xF2, 0x7D, 0x08, 0x15, 0xD9],
                            [0x62, 0xF1, 0x7E, 0x08, 0x15, 0xD9],
                            [0x62, 0xB2, 0x7E, 0x08, 0x15, 0xD9],
                            [0x62, 0xE2, 0x7E, 0x08, 0x15, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovusqd"):
                m = run(mod, CASES["vpmovusqd"],
                        {1: (1 << 128) - 1, 3: packq(1 << 32, 7)})
                self.assertEqual(m.xmm[1], 0xFFFFFFFF | 7 << 32)
                m = run(mod, CASES["vpmovusqd"],
                        {3: packq(-5, 0)})
                self.assertEqual(m.xmm[1], 0xFFFFFFFF)
            with self.subTest(mod=mod.__name__, op="vpmovusqw"):
                m = run(mod, CASES["vpmovusqw"],
                        {1: (1 << 128) - 1, 3: packq(70000, 42)})
                self.assertEqual(m.xmm[1], 65535 | 42 << 16)
            with self.subTest(mod=mod.__name__, op="vpmovusqb"):
                m = run(mod, CASES["vpmovusqb"],
                        {1: (1 << 128) - 1, 3: packq(300, 42)})
                self.assertEqual(m.xmm[1], 255 | 42 << 8)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x15, 0x58, 0x02],
                        {3: packq(1 << 32, 7)}, {0: 0x1000},
                        {0x1000: (1 << 128) - 1})
                self.assertEqual(m.memory.read(0x1010, 8),
                                 0xFFFFFFFF | 7 << 32)
                self.assertEqual(m.memory.read(0x1008, 8),
                                 (1 << 64) - 1)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x12, 0xC9],
                        {1: packq(300, 42)})
                self.assertEqual(m.xmm[1], 255 | 42 << 8)


if __name__ == "__main__":
    unittest.main()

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


def run(mod, raw, xmm, regs=None, mem=None, k=None):
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.k = [0] * 8
    machine.memory = FakeMemory()
    machine.intercepts = {}
    machine.cf = machine.zf = machine.sf = machine.of = False
    machine.pf = machine.af = False
    for index, value in xmm.items():
        machine.xmm[index] = value
    for index, value in (k or {}).items():
        machine.k[index] = value
    for index, value in (regs or {}).items():
        machine.regs[index] = value
    for addr, value in (mem or {}).items():
        machine.memory.write(addr, 16, value)
    machine.step(dec(mod, raw))
    return machine


# kshiftl*/kshiftr* k1, k2, 3
CASES = {"kshiftlb": [0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x03],
         "kshiftlw": [0xC4, 0xE3, 0xF9, 0x32, 0xCA, 0x03],
         "kshiftld": [0xC4, 0xE3, 0x79, 0x33, 0xCA, 0x03],
         "kshiftlq": [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x03],
         "kshiftrb": [0xC4, 0xE3, 0x79, 0x30, 0xCA, 0x03],
         "kshiftrw": [0xC4, 0xE3, 0xF9, 0x30, 0xCA, 0x03],
         "kshiftrd": [0xC4, 0xE3, 0x79, 0x31, 0xCA, 0x03],
         "kshiftrq": [0xC4, 0xE3, 0xF9, 0x31, 0xCA, 0x03]}
SRC = 0xF0E1D2C3B4A59687
EXPECT = {"kshiftlb": 0x38, "kshiftlw": 0xB438,
          "kshiftld": 0xA52CB438,
          "kshiftlq": 0x870E961DA52CB438,
          "kshiftrb": 0x10, "kshiftrw": 0x12D0,
          "kshiftrd": 0x1694B2D0,
          "kshiftrq": 0x1E1C3A587694B2D0}
WIDTH = {"b": 1, "w": 2, "d": 4, "q": 8}


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, name)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("k", 1), ("k", 2), 3))
                    self.assertEqual(row.width, WIDTH[name[-1]])
            with self.subTest(mod=mod.__name__):
                # X/B cleared (ignored by the CPU),
                # k7/k5 selection, imm8 extremes.
                row = dec(mod, [0xC4, 0x83, 0x79, 0x32, 0xCA, 0x03])
                self.assertEqual((row.op, row.size), ("kshiftlb", 6))
                row = dec(mod, [0xC4, 0xE3, 0x79, 0x32, 0xFD, 0xFF])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("k", 5), 255))
                row = dec(mod, [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x00])
                self.assertEqual((row.op, row.cc), ("kshiftlq", 0))
                # L cleared, pp=00/10, vvvv != 1111,
                # R cleared (dest above k7), memory
                # form (mod != 3), wrong m-mmmm.
                for raw in ([0xC4, 0xE3, 0x75, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x78, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x7A, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x71, 0x32, 0xCA, 0x03],
                            [0xC4, 0x63, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE3, 0x79, 0x32, 0x0A, 0x03],
                            [0xC4, 0xE1, 0x79, 0x32, 0xCA, 0x03],
                            [0xC4, 0xE2, 0x79, 0x32, 0xCA, 0x03]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            # Native AVX512BW/DQ vectors, src in k2.
            for name, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=name):
                    m = run(mod, raw, {}, k={2: SRC})
                    self.assertEqual(m.k[1], EXPECT[name])
            with self.subTest(mod=mod.__name__, op="shift-at-width"):
                for raw in ([0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x08],
                            [0xC4, 0xE3, 0xF9, 0x32, 0xCA, 0x10],
                            [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x40],
                            [0xC4, 0xE3, 0xF9, 0x31, 0xCA, 0xFF]):
                    m = run(mod, raw, {}, k={2: SRC})
                    self.assertEqual(m.k[1], 0)
            with self.subTest(mod=mod.__name__, op="imm0-high-bits"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x32, 0xCA, 0x00],
                        {}, k={2: SRC})
                self.assertEqual(m.k[1], 0x87)
                m = run(mod, [0xC4, 0xE3, 0xF9, 0x33, 0xCA, 0x3F],
                        {}, k={2: SRC})
                self.assertEqual(m.k[1], 0x8000000000000000)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0xC4, 0xE3, 0x79, 0x32, 0xD2, 0x03],
                        {}, k={2: SRC})
                self.assertEqual(m.k[2], 0x38)
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["kshiftlq"], {}, k={2: 0})
                self.assertEqual(m.k[1], 0)


if __name__ == "__main__":
    unittest.main()

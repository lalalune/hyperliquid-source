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


CASES = {"vpmovqd": [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xD9],
         "vpmovqw": [0x62, 0xF2, 0x7E, 0x08, 0x34, 0xD9],
         "vpmovqb": [0x62, 0xF2, 0x7E, 0x08, 0x32, 0xD9]}
MEM = {"vpmovqd": [0x62, 0xF2, 0x7E, 0x08, 0x35, 0x58, 0x02],
       "vpmovqw": [0x62, 0xF2, 0x7E, 0x08, 0x34, 0x58, 0x04],
       "vpmovqb": [0x62, 0xF2, 0x7E, 0x08, 0x32, 0x58, 0x08]}
SRC = 0x112233445566778899AABBCCDDEEFF00
EXPECT = {"vpmovqd": 0x55667788DDEEFF00,
          "vpmovqw": 0x7788FF00, "vpmovqb": 0x8800}
NBYTES = {"vpmovqd": 8, "vpmovqw": 4, "vpmovqb": 2}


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
                    row = dec(mod, MEM[op])
                    self.assertEqual(row.size, 7)
                    self.assertEqual((row.a, row.b),
                                     (("m", 0, None, 1, 16, False),
                                      ("x", 3)))
            with self.subTest(mod=mod.__name__):
                for raw in ([0x62, 0xF2, 0x7E, 0x0A, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x88, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x28, 0x35, 0xD9],
                            [0x62, 0xF2, 0x7E, 0x48, 0x35, 0xD9],
                            [0x62, 0xF2, 0xFE, 0x08, 0x35, 0xD9],
                            [0x62, 0xF2, 0x76, 0x08, 0x35, 0xD9],
                            [0x62, 0xF1, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xF6, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xB2, 0x7E, 0x08, 0x35, 0xD9],
                            [0x62, 0xE2, 0x7E, 0x08, 0x35, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for op in CASES:
                with self.subTest(mod=mod.__name__, op=op):
                    m = run(mod, CASES[op], {1: (1 << 128) - 1, 3: SRC})
                    self.assertEqual(m.xmm[1], EXPECT[op])
                    m = run(mod, MEM[op], {3: SRC}, {0: 0x1000},
                            {0x1010: (1 << 128) - 1})
                    self.assertEqual(m.memory.read(0x1010, NBYTES[op]),
                                     EXPECT[op])
                    self.assertEqual(
                        m.memory.bytes_at(0x1010 + NBYTES[op],
                                          16 - NBYTES[op]),
                        bytes([255]) * (16 - NBYTES[op]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x35, 0xC9],
                        {1: SRC})
                self.assertEqual(m.xmm[1], EXPECT["vpmovqd"])
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, CASES["vpmovqb"], {3: 0})
                self.assertEqual(m.xmm[1], 0)

if __name__ == "__main__":
    unittest.main()

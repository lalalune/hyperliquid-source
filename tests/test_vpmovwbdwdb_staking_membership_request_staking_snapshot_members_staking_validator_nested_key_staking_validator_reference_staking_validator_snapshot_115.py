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


CASES = {"vpmovwb": [0x62, 0xF2, 0x7E, 0x08, 0x30, 0xD1],
         "vpmovdw": [0x62, 0xF2, 0x7E, 0x08, 0x33, 0xD1],
         "vpmovdb": [0x62, 0xF2, 0x7E, 0x08, 0x31, 0xD1]}
WORDS = [0x01FF, 0x0202, 0x7F80, 0xFFFF, 0x0100, 0x0042, 0x8001, 0x1234]
DWORDS = [0x12345678, 0xFFFF0001, 0x80007FFF, 0xDEADBEEF]


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))
                    self.assertEqual(row.width, 4 if op == "vpmovdb" else 8)
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x30, 0x50, 0x01])
                self.assertEqual((row.a[0], row.a[4], row.b), ("m", 8, ("x", 2)))
                row = dec(mod, [0x62, 0xF2, 0x7E, 0x08, 0x31, 0x50, 0x01])
                self.assertEqual((row.a[0], row.a[4]), ("m", 4))
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x30, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x76, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x30, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x32, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x30, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x30, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovwb"):
                m = run(mod, CASES["vpmovwb"],
                        {1: (1 << 128) - 1, 2: pack(16, WORDS)})
                self.assertEqual(m.xmm[1], pack(8, [0xFF, 0x02, 0x80, 0xFF,
                                                    0x00, 0x42, 0x01, 0x34]))
            with self.subTest(mod=mod.__name__, op="vpmovdw"):
                m = run(mod, CASES["vpmovdw"],
                        {1: (1 << 128) - 1, 2: pack(32, DWORDS)})
                self.assertEqual(m.xmm[1], pack(16, [0x5678, 0x0001,
                                                     0x7FFF, 0xBEEF]))
            with self.subTest(mod=mod.__name__, op="vpmovdb"):
                m = run(mod, CASES["vpmovdb"],
                        {1: (1 << 128) - 1, 2: pack(32, DWORDS)})
                self.assertEqual(m.xmm[1], pack(8, [0x78, 0x01, 0xFF, 0xEF]))
            with self.subTest(mod=mod.__name__, op="mem-wb"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x30, 0x50, 0x01],
                        {2: pack(16, WORDS)}, {0: 0x1000},
                        {0x1008: 0xAAAAAAAAAAAAAAAA})
                self.assertEqual(m.memory.read(0x1008, 8),
                                 pack(8, [0xFF, 0x02, 0x80, 0xFF,
                                          0x00, 0x42, 0x01, 0x34]))
            with self.subTest(mod=mod.__name__, op="mem-db"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x31, 0x50, 0x01],
                        {2: pack(32, DWORDS)}, {0: 0x1000},
                        {0x1004: 0xAAAAAAAAAAAAAAAA})
                self.assertEqual(m.memory.read(0x1004, 4),
                                 pack(8, [0x78, 0x01, 0xFF, 0xEF]))
                self.assertEqual(m.memory.read(0x1008, 4), 0xAAAAAAAA)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x30, 0xC9],
                        {1: pack(16, WORDS)})
                self.assertEqual(m.xmm[1], pack(8, [0xFF, 0x02, 0x80, 0xFF,
                                                    0x00, 0x42, 0x01, 0x34]))


if __name__ == "__main__":
    unittest.main()

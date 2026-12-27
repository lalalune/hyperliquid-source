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


CASES = {"vpmovswb": ([0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD1], 8),
         "vpmovsdb": ([0x62, 0xF2, 0x7E, 0x08, 0x21, 0xD1], 4),
         "vpmovsdw": ([0x62, 0xF2, 0x7E, 0x08, 0x23, 0xD1], 8)}
MEM = {"vpmovswb": [0x62, 0xF2, 0x7E, 0x08, 0x20, 0x50, 0x02],
       "vpmovsdb": [0x62, 0xF2, 0x7E, 0x08, 0x21, 0x50, 0x04],
       "vpmovsdw": [0x62, 0xF2, 0x7E, 0x08, 0x23, 0x50, 0x02]}
WORDS = [-32768, -129, -128, -1, 0, 127, 128, 32767]
SWB = [0x80, 0x80, 0x80, 0xFF, 0x00, 0x7F, 0x7F, 0x7F]
DWORDS_B = [-100000, -129, 0, 100000]
SDB = [0x80, 0x80, 0x00, 0x7F]
DWORDS_W = [-(1 << 31), -32769, 32767, (1 << 31) - 1]
SDW = [0x8000, 0x8000, 0x7FFF, 0x7FFF]


def pack(lanes, bits):
    mask = (1 << bits) - 1
    return sum((v & mask) << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, (raw, width) in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual(row.width, width)
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 2)))
                    row = dec(mod, MEM[op])
                    self.assertEqual((row.a[0], row.a[4], row.b),
                                     ("m", 16, ("x", 2)))
            with self.subTest(mod=mod.__name__, op="reject"):
                for raw in ([0x62, 0xF2, 0x7E, 0x09, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x88, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x18, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x28, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x48, 0x20, 0xD1],
                            [0x62, 0xF2, 0xFE, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x6E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7A, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7D, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7C, 0x08, 0x20, 0xD1],
                            [0x62, 0xF1, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF3, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x22, 0xD1],
                            [0x62, 0xF2, 0x7E, 0x08, 0x10, 0xD1],
                            [0x62, 0xE2, 0x7E, 0x08, 0x20, 0xD1],
                            [0x62, 0xB2, 0x7E, 0x08, 0x20, 0xD1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpmovswb"):
                m = run(mod, CASES["vpmovswb"][0],
                        {1: (1 << 128) - 1, 2: pack(WORDS, 16)})
                self.assertEqual(m.xmm[1], pack(SWB, 8))
            with self.subTest(mod=mod.__name__, op="vpmovsdb"):
                m = run(mod, CASES["vpmovsdb"][0],
                        {1: (1 << 128) - 1, 2: pack(DWORDS_B, 32)})
                self.assertEqual(m.xmm[1], pack(SDB, 8))
            with self.subTest(mod=mod.__name__, op="vpmovsdw"):
                m = run(mod, CASES["vpmovsdw"][0],
                        {1: (1 << 128) - 1, 2: pack(DWORDS_W, 32)})
                self.assertEqual(m.xmm[1], pack(SDW, 16))
            with self.subTest(mod=mod.__name__, op="mem-swb"):
                m = run(mod, MEM["vpmovswb"],
                        {2: pack(WORDS, 16)}, {0: 0x1000},
                        {0x1010: 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA})
                self.assertEqual(m.memory.read(0x1010, 8),
                                 pack(SWB, 8))
                self.assertEqual(m.memory.bytes_at(0x1018, 1),
                                 b"\xaa")
            with self.subTest(mod=mod.__name__, op="mem-sdb"):
                m = run(mod, MEM["vpmovsdb"],
                        {2: pack(DWORDS_B, 32)}, {0: 0x1000},
                        {0x1010: 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA})
                self.assertEqual(m.memory.read(0x1010, 4),
                                 pack(SDB, 8))
                self.assertEqual(m.memory.bytes_at(0x1014, 1),
                                 b"\xaa")
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7E, 0x08, 0x20, 0xD2],
                        {2: pack(WORDS, 16)})
                self.assertEqual(m.xmm[2], pack(SWB, 8))


if __name__ == "__main__":
    unittest.main()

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


DATA = bytes([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x23, 0x45, 0x67,
              0x89, 0xAB, 0xCD, 0xEF, 0x10, 0x32, 0x54, 0x76])
INDEX = bytes([5, 62, 63, 0, 33, 17, 44, 2,
               60, 1, 30, 31, 32, 48, 49, 7])
DATA_INT = int.from_bytes(DATA, "little")
INDEX_INT = int.from_bytes(INDEX, "little")


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB])
                self.assertEqual((row.op, row.size, row.a, row.b, row.cc),
                                 ("vpshufbitqmb", 6, ("k", 1), ("x", 3), 2))
                row = dec(mod, [0x62, 0xD2, 0x2D, 0x08, 0x8F, 0xFB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("k", 7), ("x", 11), 10))
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x48, 0x01])
                self.assertEqual((row.op, row.size, row.b[0], row.b[4]),
                                 ("vpshufbitqmb", 7, "m", 16))
                row = dec(mod, [0x62, 0xF2, 0x35, 0x08, 0x8F, 0x53, 0xFE])
                self.assertEqual((row.a, row.cc, row.b[0], row.b[4]),
                                 (("k", 2), 9, "m", -32))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x8F, 0xCB],
                            [0x62, 0xF2, 0xED, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x18, 0x8F, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x8F, 0xCB],
                            [0x62, 0x72, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x8F, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x8F, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCB],
                        {2: DATA_INT, 3: INDEX_INT})
                self.assertEqual(m.k[1], 0x8DA2)
            with self.subTest(mod=mod.__name__, op="mem-index"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0x48, 0x01],
                        {2: DATA_INT}, {0: 0x1000}, {0x1010: INDEX_INT})
                self.assertEqual(m.k[1], 0x8DA2)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x8F, 0xCA],
                        {2: DATA_INT})
                self.assertEqual(m.k[1], 0xB517)
            with self.subTest(mod=mod.__name__, op="k7-extended"):
                m = run(mod, [0x62, 0xD2, 0x2D, 0x08, 0x8F, 0xFB],
                        {10: DATA_INT, 11: INDEX_INT})
                self.assertEqual(m.k[7], 0x8DA2)

if __name__ == "__main__":
    unittest.main()

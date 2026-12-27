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


# vpshufd xmm1{k1},xmm2,0x1b / {z}; vpshufhw xmm1{k2},xmm2,0x1b;
# vpshuflw xmm1{k3}{z},xmm2,0x1b
CASES = {"vpshufd": [0x62, 0xF1, 0x7D, 0x09, 0x70, 0xCA, 0x1B],
         "vpshufhw": [0x62, 0xF1, 0x7E, 0x0A, 0x70, 0xCA, 0x1B],
         "vpshuflw": [0x62, 0xF1, 0x7F, 0x8B, 0x70, 0xCA, 0x1B]}


def pack(bits, lanes):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            for op, raw in CASES.items():
                with self.subTest(mod=mod.__name__, op=op):
                    row = dec(mod, raw)
                    self.assertEqual(row.op, op)
                    self.assertEqual(row.size, len(raw))
                    self.assertEqual((row.a, row.b),
                                     (("x", 1), ("x", 2)))
                    self.assertEqual(row.cc & 0xFF, 0x1B)
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x7F, 0x8F, 0x70, 0x48, 0x01, 0x1B])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vpshuflw", "m", 16))
                self.assertEqual(row.cc, 0x1B | (7 << 8) | (1 << 16))
                for raw in ([0x62, 0xF1, 0x7D, 0x08, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x29, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x19, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7D, 0x01, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF2, 0x7D, 0x09, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x7C, 0x09, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0xFD, 0x09, 0x70, 0xCA, 0x1B],
                            [0x62, 0xF1, 0x6D, 0x09, 0x70, 0xCA, 0x1B],
                            [0x62, 0xE1, 0x7D, 0x09, 0x70, 0xCA, 0x1B],
                            [0x62, 0xB1, 0x7D, 0x09, 0x70, 0xCA, 0x1B]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpshufd"):
                m = run(mod, CASES["vpshufd"],
                        {1: pack(32, [100, 101, 102, 103]),
                         2: pack(32, [10, 11, 12, 13])}, k={1: 0b1010})
                self.assertEqual(m.xmm[1], pack(32, [100, 12, 102, 10]))
                m = run(mod, [0x62, 0xF1, 0x7D, 0x89, 0x70, 0xCA, 0x1B],
                        {1: pack(32, [100, 101, 102, 103]),
                         2: pack(32, [10, 11, 12, 13])}, k={1: 0b1010})
                self.assertEqual(m.xmm[1], pack(32, [0, 12, 0, 10]))
            with self.subTest(mod=mod.__name__, op="vpshufhw"):
                m = run(mod, CASES["vpshufhw"],
                        {1: pack(16, [100, 101, 102, 103, 104, 105, 106, 107]),
                         2: pack(16, [0, 1, 2, 3, 4, 5, 6, 7])}, k={2: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, [0, 1, 2, 3, 7, 6, 5, 4]))
            with self.subTest(mod=mod.__name__, op="vpshuflw"):
                m = run(mod, [0x62, 0xF1, 0x7F, 0x0B, 0x70, 0xCA, 0xE4],
                        {1: pack(16, [100, 101, 102, 103, 104, 105, 106, 107]),
                         2: pack(16, [0, 1, 2, 3, 4, 5, 6, 7])}, k={3: 0x55})
                self.assertEqual(m.xmm[1],
                                 pack(16, [0, 101, 2, 103, 4, 105, 6, 107]))
                m = run(mod, CASES["vpshuflw"],
                        {1: pack(16, [100, 101, 102, 103, 104, 105, 106, 107]),
                         2: pack(16, [0, 1, 2, 3, 4, 5, 6, 7])}, k={3: 0})
                self.assertEqual(m.xmm[1], 0)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF1, 0x7F, 0x8F, 0x70, 0x48, 0x01, 0x1B],
                        {1: pack(16, [100, 101, 102, 103, 104, 105, 106, 107])},
                        {0: 0x1000},
                        {0x1010: pack(16, [0, 1, 2, 3, 4, 5, 6, 7])},
                        k={7: 0xFF})
                self.assertEqual(m.xmm[1], pack(16, [3, 2, 1, 0, 4, 5, 6, 7]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x7D, 0x09, 0x70, 0xD2, 0x1B],
                        {2: pack(32, [10, 11, 12, 13])}, k={1: 0xF})
                self.assertEqual(m.xmm[2], pack(32, [13, 12, 11, 10]))

if __name__ == "__main__":
    unittest.main()

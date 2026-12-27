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


CASES = {"vpermi2b": [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xCB],
         "vpermi2w": [0x62, 0xF2, 0xED, 0x08, 0x75, 0xCB]}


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
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4], row.cc), ("m", 16, 2))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x88, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x00, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6C, 0x08, 0x75, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x75, 0xCB],
                            [0x62, 0xF1, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x75, 0xCB],
                            [0x62, 0xB2, 0x6D, 0x08, 0x75, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermi2b"):
                m = run(mod, CASES["vpermi2b"],
                        {1: pack(8, [0, 0x21, 0x1F, 0x10, 0xE5, 3,
                                     0x7F, 0x80, 1, 2, 4, 8,
                                     15, 16, 17, 31]),
                         2: pack(8, [0x10 + i for i in range(16)]),
                         3: pack(8, [0x20 + i for i in range(16)])})
                self.assertEqual(m.xmm[1], pack(8, [
                    0x10, 0x11, 0x2F, 0x20, 0x15, 0x13, 0x2F, 0x10,
                    0x11, 0x12, 0x14, 0x18, 0x1F, 0x20, 0x21, 0x2F]))
            with self.subTest(mod=mod.__name__, op="vpermi2w"):
                m = run(mod, CASES["vpermi2w"],
                        {1: pack(16, [0, 0x11, 0x0F, 0x10, 0xFFF5,
                                      3, 0x7F, 0x8008]),
                         2: pack(16, [0x1000 + i for i in range(8)]),
                         3: pack(16, [0x2000 + i for i in range(8)])})
                self.assertEqual(m.xmm[1], pack(16, [
                    0x1000, 0x1001, 0x2007, 0x1000,
                    0x1005, 0x1003, 0x2007, 0x2000]))
            with self.subTest(mod=mod.__name__, op="mem-table2"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0x48, 0x01],
                        {1: pack(8, [16, 1, 31, 2] + [0] * 12),
                         2: pack(8, [0x10 + i for i in range(16)])},
                        {0: 0x1000},
                        {0x1010: pack(8, [0x20 + i for i in range(16)])})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 pack(8, [0x20, 0x11, 0x2F, 0x12]))
            with self.subTest(mod=mod.__name__, op="alias-table2"):
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x75, 0xC9],
                        {1: pack(8, [16, 0, 1, 17] + [0] * 12),
                         2: pack(8, [0x10 + i for i in range(16)])})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 pack(8, [16, 0x10, 0x11, 0]))
            with self.subTest(mod=mod.__name__, op="alias-table1"):
                m = run(mod, [0x62, 0xF2, 0x75, 0x08, 0x75, 0xCB],
                        {1: pack(8, [0, 1, 16, 31] + [0] * 12),
                         3: pack(8, [0x20 + i for i in range(16)])})
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF,
                                 pack(8, [0, 1, 0x20, 0x2F]))


if __name__ == "__main__":
    unittest.main()

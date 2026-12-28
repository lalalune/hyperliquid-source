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


CASES = {"vcvtudq2ps": [0x62, 0xF1, 0x7F, 0x08, 0x7A, 0xCB]}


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
                                     (("x", 1), ("x", 3), None))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF1, 0x7F, 0x08, 0x7A, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF1, 0x7E, 0x08, 0x7A, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x08, 0x7A, 0xCB],
                            [0x62, 0xF1, 0xFF, 0x08, 0x7A, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x09, 0x7A, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x18, 0x7A, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x28, 0x7A, 0xCB],
                            [0x62, 0xF1, 0x7F, 0x48, 0x7A, 0xCB],
                            [0x62, 0xF1, 0x77, 0x08, 0x7A, 0xCB],
                            [0x62, 0xF2, 0x7F, 0x08, 0x7A, 0xCB],
                            [0x62, 0x61, 0x7F, 0x08, 0x7A, 0xCB],
                            [0x62, 0x91, 0x7F, 0x08, 0x7A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vcvtudq2ps"):
                m = run(mod, CASES["vcvtudq2ps"],
                        {3: pack(32, [0, 1, 16777217, 16777219])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0, 0x3F800000, 0x4B800000, 0x4B800002]))
                m = run(mod, CASES["vcvtudq2ps"],
                        {3: pack(32, [2147483648, 4294967295,
                                      4294967040, 33554433])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x4F000000, 0x4F800000,
                         0x4F7FFFFF, 0x4C000000]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF1, 0x7F, 0x08, 0x7A, 0x48, 0x01],
                        {}, {0: 0x1000},
                        {0x1010: pack(32, [9, 10, 11, 12])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x41100000, 0x41200000,
                         0x41300000, 0x41400000]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF1, 0x7F, 0x08, 0x7A, 0xC9],
                        {1: pack(32, [9, 10, 11, 12])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x41100000, 0x41200000,
                         0x41300000, 0x41400000]))


if __name__ == "__main__":
    unittest.main()

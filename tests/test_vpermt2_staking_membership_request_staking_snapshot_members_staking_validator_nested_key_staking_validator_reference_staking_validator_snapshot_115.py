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


CASES = {"vpermt2b": [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0xCB],
         "vpermt2w": [0x62, 0xF2, 0xED, 0x08, 0x7D, 0xCB],
         "vpermt2d": [0x62, 0xF2, 0x6D, 0x08, 0x7E, 0xCB],
         "vpermt2q": [0x62, 0xF2, 0xED, 0x08, 0x7E, 0xCB],
         "vpermt2ps": [0x62, 0xF2, 0x6D, 0x08, 0x7F, 0xCB],
         "vpermt2pd": [0x62, 0xF2, 0xED, 0x08, 0x7F, 0xCB]}


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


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
                    self.assertEqual((row.a, row.b, row.cc),
                                     (("x", 1), ("x", 3), 2))
            with self.subTest(mod=mod.__name__):
                row = dec(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0x48, 0x01])
                self.assertEqual((row.b[0], row.b[4]), ("m", 16))
                for raw in ([0x62, 0xF2, 0x6D, 0x09, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6D, 0x28, 0x7D, 0xCB],
                            [0x62, 0xF2, 0x6E, 0x08, 0x7D, 0xCB],
                            [0x62, 0xF3, 0x6D, 0x08, 0x7D, 0xCB],
                            [0x62, 0xE2, 0x6D, 0x08, 0x7D, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="vpermt2b"):
                idx = [0, 1, 15, 16, 17, 31, 32, 255,
                       2, 18, 3, 19, 4, 20, 5, 21]
                m = run(mod, CASES["vpermt2b"],
                        {1: pack(8, idx), 2: pack(8, range(16)),
                         3: pack(8, range(100, 116))})
                self.assertEqual(m.xmm[1], pack(8, [0, 1, 15, 100, 101,
                    115, 0, 115, 2, 102, 3, 103, 4, 104, 5, 105]))
            with self.subTest(mod=mod.__name__, op="vpermt2w"):
                m = run(mod, CASES["vpermt2w"],
                        {1: pack(16, [0, 8, 15, 16, 7, 9, 255, 1]),
                         2: pack(16, range(8)),
                         3: pack(16, range(100, 108))})
                self.assertEqual(m.xmm[1],
                                 pack(16, [0, 100, 107, 0, 7, 101, 107, 1]))
            with self.subTest(mod=mod.__name__, op="vpermt2d"):
                m = run(mod, CASES["vpermt2d"],
                        {1: pack(32, [0, 5, 7, 9]),
                         2: pack(32, [10, 11, 12, 13]),
                         3: pack(32, [20, 21, 22, 23])})
                self.assertEqual(m.xmm[1], pack(32, [10, 21, 23, 11]))
            with self.subTest(mod=mod.__name__, op="vpermt2q"):
                m = run(mod, CASES["vpermt2q"],
                        {1: pack(64, [3, 2]),
                         2: pack(64, [1000, 1001]),
                         3: pack(64, [2000, 2001])})
                self.assertEqual(m.xmm[1], pack(64, [2001, 2000]))
            with self.subTest(mod=mod.__name__, op="vpermt2ps"):
                m = run(mod, CASES["vpermt2ps"],
                        {1: pack(32, [0, 5, 7, 9]),
                         2: f32([1.5, 2.5, 3.5, 4.5]),
                         3: f32([5.5, 6.5, 7.5, 8.5])})
                self.assertEqual(m.xmm[1], f32([1.5, 6.5, 8.5, 2.5]))
            with self.subTest(mod=mod.__name__, op="vpermt2pd"):
                m = run(mod, CASES["vpermt2pd"],
                        {1: pack(64, [3, 2]),
                         2: f64([1.5, 2.5]), 3: f64([3.5, 4.5])})
                self.assertEqual(m.xmm[1], f64([4.5, 3.5]))
            with self.subTest(mod=mod.__name__, op="mem"):
                idx = [0, 16] + [1] * 14
                m = run(mod, [0x62, 0xF2, 0x6D, 0x08, 0x7D, 0x48, 0x01],
                        {1: pack(8, idx), 2: pack(8, range(16))},
                        {0: 0x1000},
                        {0x1010: pack(8, range(100, 116))})
                self.assertEqual(m.xmm[1] & 0xFFFF, 0 | (100 << 8))


if __name__ == "__main__":
    unittest.main()

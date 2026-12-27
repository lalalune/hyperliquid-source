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


# vcvtph2ps xmm1, xmm2 (aaa=0)
RAW = [0x62, 0xF2, 0x7D, 0x08, 0x13, 0xCA]


def pack(bits, lanes):
    return sum(v << (bits * i) for i, v in enumerate(lanes))


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, RAW)
                self.assertEqual(row.op, "vcvtph2ps")
                self.assertEqual(row.size, len(RAW))
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 1), ("x", 2), 0))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x13, 0x48, 0x01])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vcvtph2ps", "m", 8))
                row = dec(mod, [0x62, 0xF2, 0x7D, 0x08, 0x13, 0x48, 0xFF])
                self.assertEqual((row.op, row.b[0], row.b[4]),
                                 ("vcvtph2ps", "m", -8))
                for raw in ([0x62, 0xF2, 0x7D, 0x09, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x28, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7C, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0xFD, 0x08, 0x13, 0xCA],
                            [0x62, 0xF3, 0x7D, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0x6D, 0x08, 0x13, 0xCA],
                            [0x62, 0xF2, 0x7D, 0x18, 0x13, 0xCA],
                            [0x62, 0xE2, 0x7D, 0x08, 0x13, 0xCA],
                            [0x62, 0xB2, 0x7D, 0x08, 0x13, 0xCA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # halves 1.0, 2.0, 0.5, +Inf; upper
                # source halves must be ignored
                m = run(mod, RAW,
                        {1: pack(32, [9, 9, 9, 9]),
                         2: pack(16, [0x3C00, 0x4000, 0x3800, 0x7C00,
                                      0xFFFF, 0xFFFF, 0xFFFF, 0xFFFF])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x3F800000, 0x40000000, 0x3F000000, 0x7F800000]))
            with self.subTest(mod=mod.__name__, op="edge"):
                # min subnormal, max subnormal,
                # signalling NaN (quieted), -Inf
                m = run(mod, RAW,
                        {2: pack(16, [0x0001, 0x03FF, 0x7C01, 0xFC00])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x33800000, 0x387FC000, 0x7FC02000, 0xFF800000]))
            with self.subTest(mod=mod.__name__, op="zero"):
                m = run(mod, RAW,
                        {2: pack(16, [0x0000, 0x8000, 0x3555, 0xBC00])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x00000000, 0x80000000, 0x3EAAA000, 0xBF800000]))
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x13, 0x48, 0x01],
                        {}, {0: 0x1000},
                        {0x1008: pack(16, [0x3C00, 0x4000,
                                           0x3800, 0xBC00])})
                self.assertEqual(m.xmm[1], pack(
                    32, [0x3F800000, 0x40000000, 0x3F000000, 0xBF800000]))
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0x62, 0xF2, 0x7D, 0x08, 0x13, 0xD2],
                        {2: pack(16, [0x3C00, 0x4000, 0x3800, 0x4000])})
                self.assertEqual(m.xmm[2], pack(
                    32, [0x3F800000, 0x40000000, 0x3F000000, 0x40000000]))

if __name__ == "__main__":
    unittest.main()

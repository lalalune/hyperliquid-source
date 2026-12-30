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


# vcvtsd2ss xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xEB, 0x5A, 0xCB]
S1 = 0x1122334455667788DEADBEEFCAFEBABE
OLD = 0xAABBCCDDEEFF00112233445566778899
EXPECT = (S1 >> 32 << 32) | 0x40300000
VAL = 0x4006000000000000  # 2.75 as f64


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vcvtsd2ss", ("x", 1), ("x", 3), 2, 4))
                for raw in ([0xC4, 0xE1, 0x6B, 0x5A, 0xCB],
                            [0xC4, 0xE1, 0xEB, 0x5A, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vcvtsd2ss", ("x", 1), ("x", 3), 2, 5))
                row = dec(mod, [0xC4, 0x41, 0x2B, 0x5A, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                row = dec(mod, [0xC5, 0xEB, 0x5A, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vcvtsd2ss", ("x", 1), "m", 16, 2, 5))
                row = dec(mod, [0xC5, 0xEB, 0x5A, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1, pp none/66/F3 (vcvtss2sd), C4 pp
                # variants, wrong m-mmmm, other opcode,
                # legacy prefix or REX before VEX, EVEX.
                for raw in ([0xC5, 0xEF, 0x5A, 0xCB],
                            [0xC5, 0xE8, 0x5A, 0xCB],
                            [0xC5, 0xE9, 0x5A, 0xCB],
                            [0xC5, 0xEA, 0x5A, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x5A, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x5A, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x5A, 0xCB],
                            [0xC4, 0xE2, 0x6B, 0x5A, 0xCB],
                            [0xC4, 0xE3, 0x6B, 0x5A, 0xCB],
                            [0xC4, 0xE0, 0x6B, 0x5A, 0xCB],
                            [0xC5, 0xEB, 0x58, 0xCB],
                            [0xC5, 0xEB, 0x5C, 0xCB],
                            [0x66, 0xC5, 0xEB, 0x5A, 0xCB],
                            [0xF2, 0xC5, 0xEB, 0x5A, 0xCB],
                            [0x48, 0xC5, 0xEB, 0x5A, 0xCB],
                            [0x62, 0xF1, 0x6F, 0x08, 0x5A, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native: 2.75 -> f32 0x40300000, bits
                # 127:32 from src1 sentinel, not old dest.
                m = run(mod, CASE, {1: OLD, 2: S1, 3: VAL})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEB, 0x5A, 0xCB],
                        {1: OLD, 2: S1, 3: VAL})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2B, 0x5A, 0xCB],
                        {9: OLD, 10: S1, 11: VAL})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC5, 0xEB, 0x5A, 0x48, 0x10],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x1010: VAL | 0xFEEDFACE12345678 << 64})
                self.assertEqual(m.xmm[1], EXPECT)
                m = run(mod, [0xC5, 0xEB, 0x5A, 0x48, 0xF0],
                        {1: OLD, 2: S1}, {0: 0x1000},
                        {0x0FF0: VAL | 0xFEEDFACE12345678 << 64})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                m = run(mod, [0xC5, 0xEB, 0x5A, 0xD3], {2: S1, 3: VAL})
                self.assertEqual(m.xmm[2], EXPECT)
                m = run(mod, [0xC5, 0xEB, 0x5A, 0xDB], {2: S1, 3: VAL})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="vectors"):
                # Native-verified f64 -> f32 low lane.
                for src, lane in (
                        (0x7FF4000000000001, 0x7FE00000),
                        (0x7FF8000000000002, 0x7FC00000),
                        (0x7FF0000000000001, 0x7FC00000),
                        (0x7FFFFFFFFFFFFFFF, 0x7FFFFFFF),
                        (0xFFF4000000000003, 0xFFE00000),
                        (0x7FF0000000000000, 0x7F800000),
                        (0xFFF0000000000000, 0xFF800000),
                        (0x47EFFFFFE0000000, 0x7F7FFFFF),
                        (0x47F0000000000000, 0x7F800000),
                        (0x7FEFFFFFFFFFFFFF, 0x7F800000),
                        (0xFFEFFFFFFFFFFFFF, 0xFF800000),
                        (0x36A0000000000000, 0x00000001),
                        (0x3690000000000000, 0x00000000),
                        (0x8000000000000000, 0x80000000),
                        (0x0000000000000000, 0x00000000),
                        (0x3FF0000010000000, 0x3F800000),
                        (0x3FF0000030000000, 0x3F800002)):
                    m = run(mod, CASE, {1: OLD, 2: S1, 3: src})
                    self.assertEqual(m.xmm[1],
                                     (S1 >> 32 << 32) | lane,
                                     hex(src))


if __name__ == "__main__":
    unittest.main()

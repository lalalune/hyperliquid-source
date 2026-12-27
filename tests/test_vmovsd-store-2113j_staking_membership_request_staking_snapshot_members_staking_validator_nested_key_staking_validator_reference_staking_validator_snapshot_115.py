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


# vmovsd xmm1, xmm2, xmm3 store encoding (canonical 2-byte VEX)
CASE = [0xC5, 0xEB, 0x11, 0xD9]


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


UPPER = 0x1122334455667788
OLD_UPPER = 0xAABBCCDDEEFF0011
S1 = packd(bits(5.5), UPPER)
S2 = packd(bits(2.0), 0x9999999999999999)
EXPECT = packd(bits(2.0), UPPER)
NEG_ZERO = 0x8000000000000000
POS_INF = 0x7FF0000000000000
NEG_INF = 0xFFF0000000000000
INDEFINITE = 0xFFF8000000000000
DBL_MAX = bits(1.7976931348623157e308)


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovsd", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x6B, 0x11, 0xD9],
                            [0xC4, 0xE1, 0xEB, 0x11, 0xD9]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vmovsd", ("x", 1), ("x", 3), 2, 5))
                # vmovsd xmm11, xmm10, xmm9 (C4, VEX.B dest, VEX.R source)
                row = dec(mod, [0xC4, 0x41, 0x2B, 0x11, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 11), ("x", 9), 10))
                # vmovsd [rax+16], xmm1 (mem store, vvvv=1111, disp8 unscaled)
                row = dec(mod, [0xC5, 0xFB, 0x11, 0x48, 0x10])
                self.assertEqual((row.op, row.a[0], row.a[4], row.b,
                                  row.cc, row.size),
                                 ("vmovsd", "m", 16, ("x", 1), 0, 5))
                # vmovsd [rax-16], xmm1
                row = dec(mod, [0xC5, 0xFB, 0x11, 0x48, 0xF0])
                self.assertEqual((row.a[0], row.a[4]), ("m", -16))
                # L=1, pp none (vmovups)/66 (vmovupd)/F3
                # (vmovss store) in C5 and C4 forms, m-mmmm
                # 0F38/0F3A/none, opcode 10 load/merge form
                # (reg and mem), memory store with
                # VEX.vvvv != 1111 (native #UD), legacy
                # 66/F3 prefix or REX before VEX, and the
                # EVEX form are rejected.
                for raw in ([0xC5, 0xEF, 0x11, 0xD9],
                            [0xC5, 0xE8, 0x11, 0xD9],
                            [0xC5, 0xE9, 0x11, 0xD9],
                            [0xC5, 0xEA, 0x11, 0xD9],
                            [0xC4, 0xE1, 0x68, 0x11, 0xD9],
                            [0xC4, 0xE1, 0x69, 0x11, 0xD9],
                            [0xC4, 0xE1, 0x6A, 0x11, 0xD9],
                            [0xC4, 0xE2, 0x6B, 0x11, 0xD9],
                            [0xC4, 0xE3, 0x6B, 0x11, 0xD9],
                            [0xC4, 0xE0, 0x6B, 0x11, 0xD9],
                            [0xC5, 0xEB, 0x10, 0xCB],
                            [0xC5, 0xFB, 0x10, 0x48, 0x10],
                            [0xC4, 0xE1, 0x6B, 0x10, 0xCB],
                            [0xC5, 0xEB, 0x11, 0x48, 0x10],
                            [0xC4, 0xE1, 0x6B, 0x11, 0x48, 0x10],
                            [0x66, 0xC5, 0xEB, 0x11, 0xD9],
                            [0xF3, 0xC5, 0xEB, 0x11, 0xD9],
                            [0x48, 0xC5, 0xEB, 0x11, 0xD9],
                            [0x62, 0xF1, 0x6F, 0x08, 0x11, 0xD9]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: src2 low qword (2.0) bit-exact
                # in bits 63:0 (src1 low 5.5 ignored),
                # bits 127:64 copied from the first source
                # (UPPER), not the old dest (OLD_UPPER).
                m = run(mod, CASE,
                        {1: packd(bits(99.0), OLD_UPPER), 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEB, 0x11, 0xD9],
                        {1: packd(0, OLD_UPPER), 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2B, 0x11, 0xCB],
                        {11: packd(0, OLD_UPPER), 10: S1, 9: S2})
                self.assertEqual(m.xmm[11], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Memory store writes exactly 8 bytes (the
                # source low qword); the qword above the
                # destination in memory is untouched and
                # the source register is unchanged.
                m = run(mod, [0xC5, 0xFB, 0x11, 0x48, 0x10],
                        {1: packd(bits(2.0), 0x9999999999999999)},
                        {0: 0x1000},
                        {0x1010: packd(0xDEADBEEF00000002,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.memory.read(0x1010, 8), bits(2.0))
                self.assertEqual(m.memory.read(0x1018, 8),
                                 0xFEEDFACE12345678)
                self.assertEqual(m.xmm[1],
                                 packd(bits(2.0), 0x9999999999999999))
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xFB, 0x11, 0x48, 0xF0],
                        {1: packd(bits(2.0), 0x9999999999999999)},
                        {0: 0x1000},
                        {0x0FF0: packd(0xDEADBEEF00000002,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.memory.read(0x0FF0, 8), bits(2.0))
                self.assertEqual(m.memory.read(0x0FF8, 8),
                                 0xFEEDFACE12345678)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vmovsd xmm2, xmm2, xmm3 (store encoding)
                m = run(mod, [0xC5, 0xEB, 0x11, 0xDA], {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vmovsd xmm3, xmm2, xmm3 (store encoding):
                # upper bits still come from src1, not old
                # dest (= low source).
                m = run(mod, [0xC5, 0xEB, 0x11, 0xDB], {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="bit-exact"):
                # A move, not arithmetic: SNaN payloads are
                # NOT quieted, QNaN/inf/signed-zero bits pass
                # through exactly (native vectors), and the
                # upper bits still come from src1.
                for value in (0x7FF4000000000001, 0xFFF4000000000003,
                              0x7FF8000000000002, POS_INF, NEG_INF,
                              NEG_ZERO, 0):
                    m = run(mod, CASE,
                            {1: packd(0, OLD_UPPER), 2: S1,
                             3: packd(value, 0x9999999999999999)})
                    self.assertEqual(m.xmm[1], packd(value, UPPER))
            with self.subTest(mod=mod.__name__, op="mem-snan"):
                # Memory store: SNaN qword written bit-exact,
                # neighbour qword untouched (native).
                m = run(mod, [0xC5, 0xFB, 0x11, 0x48, 0x10],
                        {1: packd(0x7FF4000000000001,
                                  0x9999999999999999)},
                        {0: 0x1000},
                        {0x1010: packd(0xDEADBEEF00000002,
                                       0xFEEDFACE12345678)})
                self.assertEqual(m.memory.read(0x1010, 8),
                                 0x7FF4000000000001)
                self.assertEqual(m.memory.read(0x1018, 8),
                                 0xFEEDFACE12345678)

if __name__ == "__main__":
    unittest.main()

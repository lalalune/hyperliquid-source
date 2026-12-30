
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


# vdivsd xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xEB, 0x5E, 0xCB]


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


UPPER = 0x1122334455667788
OLD = packd(bits(999.0), 0xDEADBEEFCAFEBABE)
S1 = packd(bits(5.5), UPPER)
S2 = packd(bits(2.0), 0x99AABBCCDDEEFF00)
EXPECT = packd(bits(2.75), UPPER)
NEG_ZERO = 0x8000000000000000
POS_INF = 0x7FF0000000000000
NEG_INF = 0xFFF0000000000000
INDEFINITE = 0xFFF8000000000000


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vdivsd", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x6B, 0x5E, 0xCB],
                            [0xC4, 0xE1, 0xEB, 0x5E, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vdivsd", ("x", 1), ("x", 3), 2, 5))
                # vdivsd xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2B, 0x5E, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # vdivsd xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xEB, 0x5E, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vdivsd", ("x", 1), "m", 16, 2, 5))
                # vdivsd xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xEB, 0x5E, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 (C5 and C4), pp none (vdivps)/66
                # (vdivpd)/F3 (vdivss) (C5 and C4), m-mmmm
                # 0F38/0F3A/none, opcode 58 vaddsd and 5C
                # vsubsd, legacy 66/F2/F3 prefix or REX
                # before VEX, and the EVEX form are rejected.
                for raw in ([0xC5, 0xEF, 0x5E, 0xCB],
                            [0xC4, 0xE1, 0x6F, 0x5E, 0xCB],
                            [0xC5, 0xE8, 0x5E, 0xCB],
                            [0xC5, 0xE9, 0x5E, 0xCB],
                            [0xC5, 0xEA, 0x5E, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x5E, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x5E, 0xCB],
                            [0xC4, 0xE1, 0x6A, 0x5E, 0xCB],
                            [0xC4, 0xE2, 0x6B, 0x5E, 0xCB],
                            [0xC4, 0xE3, 0x6B, 0x5E, 0xCB],
                            [0xC4, 0xE0, 0x6B, 0x5E, 0xCB],
                            [0xC5, 0xEB, 0x58, 0xCB],
                            [0xC5, 0xEB, 0x5C, 0xCB],
                            [0x66, 0xC5, 0xEB, 0x5E, 0xCB],
                            [0xF2, 0xC5, 0xEB, 0x5E, 0xCB],
                            [0xF3, 0xC5, 0xEB, 0x5E, 0xCB],
                            [0x48, 0xC5, 0xEB, 0x5E, 0xCB],
                            [0x62, 0xF1, 0x7D, 0x08, 0x5E, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg-upper-src1"):
                # Native: 5.5/2.0=2.75, dest upper from the
                # first source, not the old dest sentinel.
                m = run(mod, CASE, {1: OLD, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEB, 0x5E, 0xCB],
                        {1: OLD, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2B, 0x5E, 0xCB],
                        {9: OLD, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC5, 0xEB, 0x5E, 0x48, 0x10],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x1010: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xEB, 0x5E, 0x48, 0xF0],
                        {1: OLD, 2: S1}, {0: 0x1000}, {0x0FF0: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vdivsd xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xEB, 0x5E, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vdivsd xmm3, xmm2, xmm3
                m = run(mod, [0xC5, 0xEB, 0x5E, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)
            with self.subTest(mod=mod.__name__, op="nan-src1-first"):
                # SNaN first source quieted, wins over the
                # QNaN second source (native vector).
                m = run(mod, CASE,
                        {1: OLD,
                         2: packd(0x7FF4000000000001, UPPER),
                         3: packd(0x7FF8000000000002, 0)})
                self.assertEqual(m.xmm[1],
                                 packd(0x7FFC000000000001, UPPER))
            with self.subTest(mod=mod.__name__, op="nan-src2"):
                # SNaN second source quieted (native).
                m = run(mod, CASE,
                        {1: OLD, 2: packd(bits(1.0), UPPER),
                         3: packd(0xFFF4000000000003, 0)})
                self.assertEqual(m.xmm[1],
                                 packd(0xFFFC000000000003, UPPER))
            with self.subTest(mod=mod.__name__, op="zero-zero"):
                m = run(mod, CASE,
                        {1: OLD, 2: packd(0, UPPER), 3: packd(0, 0)})
                self.assertEqual(m.xmm[1], packd(INDEFINITE, UPPER))
                m = run(mod, CASE,
                        {2: packd(NEG_ZERO, UPPER), 3: packd(0, 0)})
                self.assertEqual(m.xmm[1], packd(INDEFINITE, UPPER))
            with self.subTest(mod=mod.__name__, op="inf-inf"):
                m = run(mod, CASE,
                        {2: packd(POS_INF, UPPER),
                         3: packd(NEG_INF, 0)})
                self.assertEqual(m.xmm[1], packd(INDEFINITE, UPPER))
            with self.subTest(mod=mod.__name__, op="x-over-zero"):
                # Signed infinity, incl. negative zero divisor.
                for left, right, want in ((bits(3.0), 0, POS_INF),
                                          (bits(-3.0), 0, NEG_INF),
                                          (bits(3.0), NEG_ZERO, NEG_INF),
                                          (POS_INF, 0, POS_INF)):
                    m = run(mod, CASE,
                            {2: packd(left, UPPER), 3: packd(right, 0)})
                    self.assertEqual(m.xmm[1], packd(want, UPPER))
            with self.subTest(mod=mod.__name__, op="overflow"):
                m = run(mod, CASE,
                        {2: packd(bits(1e308), UPPER),
                         3: packd(bits(1e-308), 0)})
                self.assertEqual(m.xmm[1], packd(POS_INF, UPPER))
                m = run(mod, CASE,
                        {2: packd(bits(-1e308), UPPER),
                         3: packd(bits(1e-308), 0)})
                self.assertEqual(m.xmm[1], packd(NEG_INF, UPPER))
            with self.subTest(mod=mod.__name__, op="signed-zeros"):
                # -0/2=-0, 0/-2=-0, -0/-2=+0, 2/-inf=-0.
                for left, right, want in ((NEG_ZERO, bits(2.0), NEG_ZERO),
                                          (0, bits(-2.0), NEG_ZERO),
                                          (NEG_ZERO, bits(-2.0), 0),
                                          (bits(2.0), NEG_INF, NEG_ZERO)):
                    m = run(mod, CASE,
                            {2: packd(left, UPPER), 3: packd(right, 0)})
                    self.assertEqual(m.xmm[1], packd(want, UPPER))


if __name__ == "__main__":
    unittest.main()

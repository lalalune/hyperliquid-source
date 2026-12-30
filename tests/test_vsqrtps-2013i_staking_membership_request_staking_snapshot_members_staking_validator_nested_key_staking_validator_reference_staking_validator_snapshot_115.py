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


# vsqrtps xmm1, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xF8, 0x51, 0xCB]


def pack(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# 4.0, 9.0, 16.0, 2.0 -> 2.0, 3.0, 4.0, sqrt(2)
SRC = pack([0x40800000, 0x41100000, 0x41800000, 0x40000000])
EXPECT = pack([0x40000000, 0x40400000, 0x40800000, 0x3FB504F3])
# qNaN payload, sNaN, -inf, -0 -> quieted NaNs, indefinite QNaN, -0
SPECIAL = pack([0x7FC00001, 0x7F800001, 0xFF800000, 0x80000000])
SPECIAL_EXPECT = pack([0x7FC00001, 0x7FC00001, 0xFFC00000, 0x80000000])
# -1.0, +inf, +0, 1.0 -> indefinite QNaN, +inf, +0, 1.0
NEG = pack([0xBF800000, 0x7F800000, 0x00000000, 0x3F800000])
NEG_EXPECT = pack([0xFFC00000, 0x7F800000, 0x00000000, 0x3F800000])


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vsqrtps", ("x", 1), ("x", 3),
                                  None, 16, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x78, 0x51, 0xCB],
                            [0xC4, 0xE1, 0xF8, 0x51, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc,
                                      row.width, row.size),
                                     ("vsqrtps", ("x", 1), ("x", 3),
                                      None, 16, 5))
                # vsqrtps xmm9, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x78, 0x51, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), None))
                # vsqrtps xmm1, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xF8, 0x51, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vsqrtps", ("x", 1), "m", 16, None, 5))
                # vsqrtps xmm1, [rax-16]
                row = dec(mod, [0xC5, 0xF8, 0x51, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 ymm form, pp=66/F3/F2 (vsqrtpd/vsqrtss/
                # vsqrtsd, C5 and C4), m-mmmm 0F38/0F3A/none,
                # VEX.vvvv not 1111 (native #UD, C5 and C4),
                # opcode 50 vmovmskps, 52 vrsqrtps and 53
                # vrcpps, legacy 66/F3 prefix or REX before
                # VEX, and the EVEX form are rejected.
                for raw in ([0xC5, 0xFC, 0x51, 0xCB],
                            [0xC5, 0xF9, 0x51, 0xCB],
                            [0xC5, 0xFA, 0x51, 0xCB],
                            [0xC5, 0xFB, 0x51, 0xCB],
                            [0xC4, 0xE1, 0x7C, 0x51, 0xCB],
                            [0xC4, 0xE1, 0x79, 0x51, 0xCB],
                            [0xC4, 0xE1, 0x7A, 0x51, 0xCB],
                            [0xC4, 0xE1, 0x7B, 0x51, 0xCB],
                            [0xC4, 0xE2, 0x78, 0x51, 0xCB],
                            [0xC4, 0xE3, 0x78, 0x51, 0xCB],
                            [0xC4, 0xE0, 0x78, 0x51, 0xCB],
                            [0xC5, 0xE8, 0x51, 0xCB],
                            [0xC5, 0xF0, 0x51, 0xCB],
                            [0xC5, 0x80, 0x51, 0xCB],
                            [0xC4, 0xE1, 0x70, 0x51, 0xCB],
                            [0xC5, 0xF8, 0x50, 0xCB],
                            [0xC5, 0xF8, 0x52, 0xCB],
                            [0xC5, 0xF8, 0x53, 0xCB],
                            [0x66, 0xC5, 0xF8, 0x51, 0xCB],
                            [0xF3, 0xC5, 0xF8, 0x51, 0xCB],
                            [0x48, 0xC5, 0xF8, 0x51, 0xCB],
                            [0x62, 0xF1, 0x7C, 0x48, 0x51, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Native vector: sqrt(4, 9, 16, 2).
                m = run(mod, CASE, {1: NEG, 3: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[3], SRC)
            with self.subTest(mod=mod.__name__, op="special"):
                # NaN quieted/payload kept, -inf -> indefinite
                # QNaN, sqrt(-0) = -0 (native vector).
                m = run(mod, CASE, {3: SPECIAL})
                self.assertEqual(m.xmm[1], SPECIAL_EXPECT)
            with self.subTest(mod=mod.__name__, op="negative-inf-zero"):
                m = run(mod, CASE, {3: NEG})
                self.assertEqual(m.xmm[1], NEG_EXPECT)
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xF8, 0x51, 0xCB], {3: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x78, 0x51, 0xCB], {11: SRC})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                m = run(mod, [0xC5, 0xF8, 0x51, 0x48, 0x10],
                        {}, {0: 0x1000}, {0x1010: SRC})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xF8, 0x51, 0x48, 0xF0],
                        {}, {0: 0x1000}, {0x0FF0: SPECIAL})
                self.assertEqual(m.xmm[1], SPECIAL_EXPECT)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vsqrtps xmm3, xmm3
                m = run(mod, [0xC5, 0xF8, 0x51, 0xDB], {3: SRC})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()

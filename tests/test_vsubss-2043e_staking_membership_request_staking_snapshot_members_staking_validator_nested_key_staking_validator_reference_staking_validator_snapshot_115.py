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


# vsubss xmm1, xmm2, xmm3 (canonical 2-byte VEX, pp=F3)
CASE = [0xC5, 0xEA, 0x5C, 0xCB]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# First source low 5.5 with distinctive upper dwords; second
# source low 1.5 with garbage upper dwords that must not leak;
# old destination is a sentinel whose upper dwords must NOT be
# preserved: dest[127:32] comes from the first source (native).
S1 = pack32([0x40B00000, 0x11111111, 0x22222222, 0x33333333])
S2 = pack32([0x3FC00000, 0x44444444, 0x55555555, 0x66666666])
SENTINEL = pack32([0x99999999, 0xDEADBEEF, 0xCAFEBABE, 0x0BADF00D])
EXPECT = pack32([0x40800000, 0x11111111, 0x22222222, 0x33333333])
UPPER = [0x11111111, 0x22222222, 0x33333333]

# Scalar low-dword cases (native vectors): first, second, result.
# sNaN quieted, second-source NaN kept/quieted, first NaN wins
# over second, inf-inf indefinite QNaN, overflow to signed
# infinity, signed zeros (+0-+0=+0, -0-(-0)=+0, -0-+0=-0,
# +0-(-0)=+0).
SCALAR = [
    (0x7F800001, 0x3F800000, 0x7FC00001),
    (0x3F800000, 0xFFC00001, 0xFFC00001),
    (0x3F800000, 0x7F800001, 0x7FC00001),
    (0x7FC00002, 0x7F800001, 0x7FC00002),
    (0x7F800000, 0x7F800000, 0xFFC00000),
    (0xFF800000, 0xFF800000, 0xFFC00000),
    (0x7F7FFFFF, 0xFF7FFFFF, 0x7F800000),
    (0xFF7FFFFF, 0x7F7FFFFF, 0xFF800000),
    (0x00000000, 0x00000000, 0x00000000),
    (0x80000000, 0x80000000, 0x00000000),
    (0x80000000, 0x00000000, 0x80000000),
    (0x00000000, 0x80000000, 0x00000000),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vsubss", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x6A, 0x5C, 0xCB],
                            [0xC4, 0xE1, 0xEA, 0x5C, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vsubss", ("x", 1), ("x", 3), 2, 5))
                # vsubss xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2A, 0x5C, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # vsubss xmm1, xmm2, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xEA, 0x5C, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vsubss", ("x", 1), "m", 16, 2, 5))
                # vsubss xmm1, xmm2, [rax-16]
                row = dec(mod, [0xC5, 0xEA, 0x5C, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 (not a valid vsubss encoding), pp=none
                # vsubps / 66 vsubpd / F2 vsubsd (C5 and C4),
                # m-mmmm 0F38/0F3A/none, opcode 58 vaddss and
                # 5E vdivss, legacy 66/F3 prefix or REX before
                # VEX, and the separate EVEX form are rejected.
                for raw in ([0xC5, 0xEE, 0x5C, 0xCB],
                            [0xC5, 0xE8, 0x5C, 0xCB],
                            [0xC5, 0xE9, 0x5C, 0xCB],
                            [0xC5, 0xEB, 0x5C, 0xCB],
                            [0xC4, 0xE1, 0x6E, 0x5C, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x5C, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x5C, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x5C, 0xCB],
                            [0xC4, 0xE2, 0x6A, 0x5C, 0xCB],
                            [0xC4, 0xE3, 0x6A, 0x5C, 0xCB],
                            [0xC4, 0xE0, 0x6A, 0x5C, 0xCB],
                            [0xC5, 0xEA, 0x58, 0xCB],
                            [0xC5, 0xEA, 0x5E, 0xCB],
                            [0x66, 0xC5, 0xEA, 0x5C, 0xCB],
                            [0xF3, 0xC5, 0xEA, 0x5C, 0xCB],
                            [0x48, 0xC5, 0xEA, 0x5C, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x08, 0x5C, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg-upper-src1"):
                m = run(mod, CASE, {1: SENTINEL, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            for first, second, result in SCALAR:
                with self.subTest(mod=mod.__name__, first=hex(first),
                                  second=hex(second)):
                    m = run(mod, CASE,
                            {1: SENTINEL,
                             2: pack32([first] + UPPER),
                             3: pack32([second, 9, 9, 9])})
                    self.assertEqual(m.xmm[1],
                                     pack32([result] + UPPER))
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEA, 0x5C, 0xCB],
                        {1: SENTINEL, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2A, 0x5C, 0xCB],
                        {9: SENTINEL, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Garbage dwords after the 4-byte scalar in
                # memory must not affect the result.
                mem = pack32([0x3FC00000, 0xDEADBEEF,
                              0xDEADBEEF, 0xDEADBEEF])
                m = run(mod, [0xC5, 0xEA, 0x5C, 0x48, 0x10],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x1010: mem})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                mem = pack32([0x3FC00000, 0xDEADBEEF,
                              0xDEADBEEF, 0xDEADBEEF])
                m = run(mod, [0xC5, 0xEA, 0x5C, 0x48, 0xF0],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x0FF0: mem})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem-reads-4"):
                machine = mod.Machine.__new__(mod.Machine)
                machine.regs = [0] * 16
                machine.xmm = [0] * 16
                machine.memory = FakeMemory()
                machine.intercepts = {}
                machine.cf = machine.zf = machine.sf = False
                machine.of = machine.pf = machine.af = False
                machine.regs[0] = 0x1000
                machine.xmm[1] = SENTINEL
                machine.xmm[2] = S1
                machine.memory.write(0x1010, 4, 0x3FC00000)
                reads = []
                orig_read = machine.memory.read
                def tracking_read(addr, count):
                    reads.append(count)
                    return orig_read(addr, count)
                machine.memory.read = tracking_read
                machine.step(dec(mod, [0xC5, 0xEA, 0x5C, 0x48, 0x10]))
                self.assertEqual(machine.xmm[1], EXPECT)
                self.assertIn(4, reads)
                self.assertNotIn(16, reads)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vsubss xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xEA, 0x5C, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vsubss xmm3, xmm2, xmm3: upper from src1,
                # not from the old dest (src2 upper garbage)
                m = run(mod, [0xC5, 0xEA, 0x5C, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()

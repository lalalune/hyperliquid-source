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


# vmovss xmm1, xmm2, xmm3 (canonical 2-byte VEX)
CASE = [0xC5, 0xEA, 0x10, 0xCB]


def pack32(values):
    return sum((v & 0xFFFFFFFF) << (32 * i) for i, v in enumerate(values))


# Register form: dest low dword is the second source low
# dword bit-exact and dest bits 127:32 come from the first
# source, not from the old dest.  Old dest upper is a
# sentinel, second source upper and first source low are
# garbage; none may appear in the result (native vector).
UPPER = [0x11223344, 0x55667788, 0x99AABBCC]
SENTINEL = pack32([0x11111111, 0xA5A5A5A5, 0xA5A5A5A5, 0xA5A5A5A5])
GARBAGE = [0xDEADBEEF, 0xDEADBEEF, 0xDEADBEEF]


def src1(low):
    return pack32([low] + UPPER)


def src2(low):
    return pack32([low] + GARBAGE)


def expect(low):
    return pack32([low] + UPPER)


S1, S2, EXPECT = src1(0x11111111), src2(0x3FC00000), expect(0x3FC00000)
# Low dwords copied bit-exact (native vectors): an sNaN is
# NOT quieted, qNaN and negative NaN payloads are kept,
# signed zero, denormal, infinity and max finite unchanged.
VECTORS = [0x3FC00000, 0x7F800001, 0xFFC00001, 0xFF800002,
           0x80000000, 0x00000000, 0x00000001, 0x7F800000,
           0x7F7FFFFF]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vmovss", ("x", 1), ("x", 3), 2, 4))
                # 3-byte VEX form, W=0 and W=1 ignored (WIG)
                for raw in ([0xC4, 0xE1, 0x6A, 0x10, 0xCB],
                            [0xC4, 0xE1, 0xEA, 0x10, 0xCB]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                     ("vmovss", ("x", 1), ("x", 3), 2, 5))
                # vmovss xmm9, xmm10, xmm11 (C4, VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x2A, 0x10, 0xCB])
                self.assertEqual((row.a, row.b, row.cc),
                                 (("x", 9), ("x", 11), 10))
                # Memory form is two-operand (VEX.vvvv=1111,
                # cc None): vmovss xmm1, [rax+16] and
                # [rax-16] (disp8 unscaled), C4 W=0/W=1.
                row = dec(mod, [0xC5, 0xFA, 0x10, 0x48, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.size),
                                 ("vmovss", ("x", 1), "m", 16, None, 5))
                row = dec(mod, [0xC5, 0xFA, 0x10, 0x48, 0xF0])
                self.assertEqual((row.b[0], row.b[4], row.cc),
                                 ("m", -16, None))
                for raw in ([0xC4, 0xE1, 0x7A, 0x10, 0x48, 0x10],
                            [0xC4, 0xE1, 0xFA, 0x10, 0x48, 0x10]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b[0],
                                      row.cc, row.size),
                                     ("vmovss", ("x", 1), "m", None, 6))
                # L=1, pp=none vmovups / 66 vmovupd / F2
                # vmovsd (C5 and C4), m-mmmm 0F38/0F3A/none,
                # opcode 11 vmovss store form (register and
                # canonical memory store), opcode 28, a
                # memory source with VEX.vvvv other than
                # 1111 (C5 and C4, #UD on the CPU), legacy
                # 66/F3 prefix or REX before VEX, and the
                # separate EVEX form are rejected.
                for raw in ([0xC5, 0xEE, 0x10, 0xCB],
                            [0xC5, 0xE8, 0x10, 0xCB],
                            [0xC5, 0xE9, 0x10, 0xCB],
                            [0xC5, 0xEB, 0x10, 0xCB],
                            [0xC4, 0xE1, 0x6E, 0x10, 0xCB],
                            [0xC4, 0xE1, 0x68, 0x10, 0xCB],
                            [0xC4, 0xE1, 0x69, 0x10, 0xCB],
                            [0xC4, 0xE1, 0x6B, 0x10, 0xCB],
                            [0xC4, 0xE2, 0x6A, 0x10, 0xCB],
                            [0xC4, 0xE3, 0x6A, 0x10, 0xCB],
                            [0xC4, 0xE0, 0x6A, 0x10, 0xCB],
                            [0xC5, 0xEA, 0x11, 0xCB],
                            [0xC5, 0xFA, 0x11, 0x08],
                            [0xC5, 0xEA, 0x28, 0xCB],
                            [0xC5, 0xEA, 0x10, 0x48, 0x10],
                            [0xC4, 0xE1, 0x6A, 0x10, 0x48, 0x10],
                            [0x66, 0xC5, 0xEA, 0x10, 0xCB],
                            [0xF3, 0xC5, 0xEA, 0x10, 0xCB],
                            [0x48, 0xC5, 0xEA, 0x10, 0xCB],
                            [0x62, 0xF1, 0x6E, 0x09, 0x10, 0xCB]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__, op="reg"):
                # Old dest upper sentinel must be replaced by
                # first source upper; second source upper
                # garbage and first source low are ignored.
                m = run(mod, CASE, {1: SENTINEL, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
                self.assertEqual(m.xmm[2], S1)
                self.assertEqual(m.xmm[3], S2)
            for low in VECTORS:
                with self.subTest(mod=mod.__name__, op="vector",
                                  low=hex(low)):
                    # Bit-exact low dword, incl. sNaN not
                    # quieted (native vector).
                    m = run(mod, CASE, {1: SENTINEL, 2: S1,
                                        3: src2(low)})
                    self.assertEqual(m.xmm[1], expect(low))
            with self.subTest(mod=mod.__name__, op="c4-w1"):
                m = run(mod, [0xC4, 0xE1, 0xEA, 0x10, 0xCB],
                        {1: SENTINEL, 2: S1, 3: S2})
                self.assertEqual(m.xmm[1], EXPECT)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x2A, 0x10, 0xCB],
                        {9: SENTINEL, 10: S1, 11: S2})
                self.assertEqual(m.xmm[9], EXPECT)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Two-operand memory form: only the low 4
                # memory bytes are the source (sNaN payload
                # bit-exact, bytes after them are 0xFF
                # garbage) and dest bits 127:32 are zeroed,
                # not taken from any register (native).
                m = run(mod, [0xC5, 0xFA, 0x10, 0x48, 0x10],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x1010: pack32([0x7F800001, 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF])})
                self.assertEqual(m.xmm[1], 0x7F800001)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC5, 0xFA, 0x10, 0x48, 0xF0],
                        {1: SENTINEL, 2: S1}, {0: 0x1000},
                        {0x0FF0: pack32([0x3FC00000, 0xFFFFFFFF,
                                         0xFFFFFFFF, 0xFFFFFFFF])})
                self.assertEqual(m.xmm[1], 0x3FC00000)
            with self.subTest(mod=mod.__name__, op="alias-src1"):
                # vmovss xmm2, xmm2, xmm3
                m = run(mod, [0xC5, 0xEA, 0x10, 0xD3],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[2], EXPECT)
            with self.subTest(mod=mod.__name__, op="alias-src2"):
                # vmovss xmm3, xmm2, xmm3: upper bits come
                # from the first source, not the old dest
                # (second source) upper.
                m = run(mod, [0xC5, 0xEA, 0x10, 0xDB],
                        {2: S1, 3: S2})
                self.assertEqual(m.xmm[3], EXPECT)


if __name__ == "__main__":
    unittest.main()

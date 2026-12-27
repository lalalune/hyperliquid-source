import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_snapshot_members115  # noqa: E402
import staking_validator_nested_key115  # noqa: E402
import staking_validator_reference115  # noqa: E402
import staking_validator_snapshot115  # noqa: E402
import transport_hpack_decode_115  # noqa: E402

MODS = (staking_snapshot_members115, staking_validator_nested_key115, staking_validator_reference115, staking_validator_snapshot115, transport_hpack_decode_115,)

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


# vcvtss2si eax, xmm3 (canonical 2-byte VEX, W implicit 0)
CASE = [0xC5, 0xFA, 0x2D, 0xC3]
# vcvtss2si rax, xmm3 (3-byte VEX, W=1)
CASE64 = [0xC4, 0xE1, 0xFA, 0x2D, 0xC3]
SENTINEL = 0xAAAAAAAAAAAAAAAA


def src(low):
    # Low dword is the source; upper dwords are garbage.
    return low | (0xDEADBEEF << 32) | (0xDEADBEEF << 64) | (0xDEADBEEF << 96)


# (source f32 bits, dest r32 value zero-extended to 64 bits)
# native vectors (MXCSR default round-to-nearest-even):
# ties 5.5->6, -5.5->-6, 4.5->4, -4.5->-4, 2.5->2, 3.5->4,
# 0.5->0, -0.5->0, just below 1 rounds to 1, -0, denormal,
# NaN (qNaN and sNaN), infinities and overflow give the
# indefinite 0x80000000, -2^31 is in range, just below 2^31.
VECTORS32 = [
    (0x40B00000, 6),
    (0xC0B00000, 0xFFFFFFFA),
    (0x40900000, 4),
    (0xC0900000, 0xFFFFFFFC),
    (0x40200000, 2),
    (0x40600000, 4),
    (0x3F000000, 0),
    (0xBF000000, 0),
    (0x3FC00000, 2),
    (0x3F7FFFFF, 1),
    (0xBF7FFFFF, 0xFFFFFFFF),
    (0x80000000, 0),
    (0x00000001, 0),
    (0x7FC00000, 0x80000000),
    (0x7F800001, 0x80000000),
    (0x7F800000, 0x80000000),
    (0xFF800000, 0x80000000),
    (0x4F000000, 0x80000000),
    (0xCF000000, 0x80000000),
    (0x4EFFFFFF, 0x7FFFFF80),
    (0x7F7FFFFF, 0x80000000),
]
# (source f32 bits, dest r64 value) native vectors: RNE
# ties, 2^31 is in range for W=1, 2^63 overflows to the
# indefinite value, -2^63 is in range and equals the
# indefinite bit pattern.
VECTORS64 = [
    (0x40B00000, 6),
    (0xC0B00000, 0xFFFFFFFFFFFFFFFA),
    (0x40900000, 4),
    (0xC0900000, 0xFFFFFFFFFFFFFFFC),
    (0x80000000, 0),
    (0x7FC00000, 0x8000000000000000),
    (0x7F800001, 0x8000000000000000),
    (0xFF800000, 0x8000000000000000),
    (0x4F000000, 0x80000000),
    (0xCF000000, 0xFFFFFFFF80000000),
    (0x5F000000, 0x8000000000000000),
    (0xDF000000, 0x8000000000000000),
    (0x7F7FFFFF, 0x8000000000000000),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vcvtss2si", ("r", 0), ("x", 3),
                                  None, 4, 4))
                # 3-byte VEX form, W=0 gives r32, W=1 r64
                row = dec(mod, [0xC4, 0xE1, 0x7A, 0x2D, 0xC3])
                self.assertEqual((row.a, row.b, row.width, row.size),
                                 (("r", 0), ("x", 3), 4, 5))
                row = dec(mod, CASE64)
                self.assertEqual((row.a, row.b, row.width, row.size),
                                 (("r", 0), ("x", 3), 8, 5))
                # vcvtss2si r9d/r9, xmm11 (C4, VEX.R/VEX.B)
                row = dec(mod, [0xC4, 0x41, 0x7A, 0x2D, 0xCB])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 9), ("x", 11), 4))
                row = dec(mod, [0xC4, 0x41, 0xFA, 0x2D, 0xCB])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 9), ("x", 11), 8))
                # L is ignored natively: L=1 forms decode too
                row = dec(mod, [0xC5, 0xFE, 0x2D, 0xC3])
                self.assertEqual((row.op, row.width), ("vcvtss2si", 4))
                row = dec(mod, [0xC4, 0xE1, 0x7E, 0x2D, 0xC3])
                self.assertEqual((row.op, row.width), ("vcvtss2si", 4))
                # vcvtss2si eax, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xFA, 0x2D, 0x40, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.width, row.size),
                                 ("vcvtss2si", ("r", 0), "m", 16, 4, 5))
                # vcvtss2si rax, [rax-16]
                row = dec(mod, [0xC4, 0xE1, 0xFA, 0x2D, 0x40, 0xF0])
                self.assertEqual((row.b[0], row.b[4], row.width),
                                 ("m", -16, 8))
                # VEX.vvvv != 1111 (#UD natively), pp=F2
                # vcvtsd2si / 66 / none, m-mmmm 0F38/0F3A/none,
                # opcode 2C vcvttss2si, legacy 66/F3 prefix or
                # REX before VEX, and the separate EVEX form
                # are rejected.
                for raw in ([0xC5, 0xEA, 0x2D, 0xC3],
                            [0xC4, 0xE1, 0x6A, 0x2D, 0xC3],
                            [0xC5, 0xFB, 0x2D, 0xC3],
                            [0xC5, 0xF9, 0x2D, 0xC3],
                            [0xC5, 0xF8, 0x2D, 0xC3],
                            [0xC4, 0xE2, 0x7A, 0x2D, 0xC3],
                            [0xC4, 0xE3, 0x7A, 0x2D, 0xC3],
                            [0xC4, 0xE0, 0x7A, 0x2D, 0xC3],
                            [0xC5, 0xFA, 0x2C, 0xC3],
                            [0x66, 0xC5, 0xFA, 0x2D, 0xC3],
                            [0xF3, 0xC5, 0xFA, 0x2D, 0xC3],
                            [0x48, 0xC5, 0xFA, 0x2D, 0xC3],
                            [0x62, 0xF1, 0x6E, 0x09, 0x2D, 0xC3]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        for mod in MODS:
            for bits, expect in VECTORS32:
                with self.subTest(mod=mod.__name__, op="w0",
                                  bits=hex(bits)):
                    # Old dest sentinel: upper 32 bits must be
                    # zeroed for W=0, source upper ignored.
                    m = run(mod, CASE, {3: src(bits)}, {0: SENTINEL})
                    self.assertEqual(m.regs[0], expect)
            for bits, expect in VECTORS64:
                with self.subTest(mod=mod.__name__, op="w1",
                                  bits=hex(bits)):
                    m = run(mod, CASE64, {3: src(bits)}, {0: SENTINEL})
                    self.assertEqual(m.regs[0], expect)
            with self.subTest(mod=mod.__name__, op="c4-w0"):
                m = run(mod, [0xC4, 0xE1, 0x7A, 0x2D, 0xC3],
                        {3: src(0xC0B00000)}, {0: SENTINEL})
                self.assertEqual(m.regs[0], 0xFFFFFFFA)
            with self.subTest(mod=mod.__name__, op="l1"):
                m = run(mod, [0xC5, 0xFE, 0x2D, 0xC3],
                        {3: src(0xC0B00000)}, {0: SENTINEL})
                self.assertEqual(m.regs[0], 0xFFFFFFFA)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x7A, 0x2D, 0xCB],
                        {11: src(0xC0B00000)}, {9: SENTINEL})
                self.assertEqual(m.regs[9], 0xFFFFFFFA)
                m = run(mod, [0xC4, 0x41, 0xFA, 0x2D, 0xCB],
                        {11: src(0xC0B00000)}, {9: SENTINEL})
                self.assertEqual(m.regs[9], 0xFFFFFFFFFFFFFFFA)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Only the low 4 memory bytes are the source;
                # bytes after them are 0xFF garbage.  The base
                # register is also the destination.
                m = run(mod, [0xC5, 0xFA, 0x2D, 0x40, 0x10],
                        {}, {0: 0x1000},
                        {0x1010: 0xC0B00000 | (0xFFFFFFFF << 32)})
                self.assertEqual(m.regs[0], 0xFFFFFFFA)
            with self.subTest(mod=mod.__name__, op="mem-negdisp"):
                m = run(mod, [0xC4, 0xE1, 0xFA, 0x2D, 0x40, 0xF0],
                        {}, {0: 0x1000},
                        {0x0FF0: 0xC0B00000 | (0xFFFFFFFF << 32)})
                self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFA)


if __name__ == "__main__":
    unittest.main()

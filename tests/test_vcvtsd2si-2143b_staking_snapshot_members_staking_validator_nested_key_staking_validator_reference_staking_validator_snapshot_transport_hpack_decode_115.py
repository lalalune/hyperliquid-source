
import pathlib
import struct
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


# vcvtsd2si eax, xmm1 (canonical 2-byte VEX, W=0)
CASE = [0xC5, 0xFB, 0x2D, 0xC1]
# vcvtsd2si rax, xmm1 (3-byte VEX, W=1)
CASE64 = [0xC4, 0xE1, 0xFB, 0x2D, 0xC1]
SENTINEL = 0xAABBCCDDEEFF0011
IND32 = 0x80000000
IND64 = 0x8000000000000000


def packd(lo, hi):
    return lo | hi << 64


def bits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc,
                                  row.width, row.size),
                                 ("vcvtsd2si", ("r", 0), ("x", 1),
                                  None, 4, 4))
                # C4 W=0 decodes the same as C5; W=1 is r64.
                row = dec(mod, [0xC4, 0xE1, 0x7B, 0x2D, 0xC1])
                self.assertEqual((row.a, row.b, row.width, row.size),
                                 (("r", 0), ("x", 1), 4, 5))
                row = dec(mod, CASE64)
                self.assertEqual((row.a, row.b, row.width, row.size),
                                 (("r", 0), ("x", 1), 8, 5))
                # VEX.L is ignored natively (L=1 executes the
                # same), in both C5 and C4 W=0/W=1 forms.
                for raw, width in (([0xC5, 0xFF, 0x2D, 0xC1], 4),
                                   ([0xC4, 0xE1, 0x7F, 0x2D, 0xC1], 4),
                                   ([0xC4, 0xE1, 0xFF, 0x2D, 0xC1], 8)):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.width),
                                     ("vcvtsd2si", width))
                # vcvtsd2si r9d, xmm10 and r9, xmm10 (C4,
                # VEX.R and VEX.B).
                row = dec(mod, [0xC4, 0x41, 0x7B, 0x2D, 0xCA])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 9), ("x", 10), 4))
                row = dec(mod, [0xC4, 0x41, 0xFB, 0x2D, 0xCA])
                self.assertEqual((row.a, row.b, row.width),
                                 (("r", 9), ("x", 10), 8))
                # vcvtsd2si eax, [rax+16] (disp8 unscaled)
                row = dec(mod, [0xC5, 0xFB, 0x2D, 0x40, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.cc, row.width, row.size),
                                 ("vcvtsd2si", ("r", 0), "m", 16,
                                  None, 4, 5))
                # vcvtsd2si rax, [rax-16]
                row = dec(mod, [0xC4, 0xE1, 0xFB, 0x2D, 0x40, 0xF0])
                self.assertEqual((row.b[0], row.b[4], row.width),
                                 ("m", -16, 8))
                # VEX.vvvv != 1111 (native #UD) in C5 and C4
                # W=0/W=1 forms, pp none/66/F3, m-mmmm
                # 0F38/0F3A/none, opcode 2C (vcvttsd2si,
                # truncating) and 2A, legacy 66/F2 prefix or
                # REX before VEX, and the EVEX form are
                # rejected.
                for raw in ([0xC5, 0xF3, 0x2D, 0xC1],
                            [0xC4, 0xE1, 0x73, 0x2D, 0xC1],
                            [0xC4, 0xE1, 0xF3, 0x2D, 0xC1],
                            [0xC5, 0xF8, 0x2D, 0xC1],
                            [0xC5, 0xF9, 0x2D, 0xC1],
                            [0xC5, 0xFA, 0x2D, 0xC1],
                            [0xC4, 0xE1, 0x78, 0x2D, 0xC1],
                            [0xC4, 0xE1, 0x79, 0x2D, 0xC1],
                            [0xC4, 0xE1, 0x7A, 0x2D, 0xC1],
                            [0xC4, 0xE2, 0x7B, 0x2D, 0xC1],
                            [0xC4, 0xE3, 0x7B, 0x2D, 0xC1],
                            [0xC4, 0xE0, 0x7B, 0x2D, 0xC1],
                            [0xC5, 0xFB, 0x2C, 0xC1],
                            [0xC4, 0xE1, 0xFB, 0x2C, 0xC1],
                            [0xC5, 0xFB, 0x2A, 0xC1],
                            [0x66, 0xC5, 0xFB, 0x2D, 0xC1],
                            [0xF2, 0xC5, 0xFB, 0x2D, 0xC1],
                            [0x48, 0xC5, 0xFB, 0x2D, 0xC1],
                            [0x62, 0xF1, 0xFB, 0x09, 0x2D, 0xC1]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)

    def test_execute(self):
        # (source bits, W=0 result zero-extended, W=1 result);
        # native vectors, dest preset to SENTINEL.
        vectors = [
            (bits(3.5), 4, 4),
            (bits(4.5), 4, 4),
            (bits(-3.5), 0xFFFFFFFC, 0xFFFFFFFFFFFFFFFC),
            (bits(-4.5), 0xFFFFFFFC, 0xFFFFFFFFFFFFFFFC),
            (bits(3.99), 4, 4),
            (bits(-3.99), 0xFFFFFFFC, 0xFFFFFFFFFFFFFFFC),
            (bits(0.5), 0, 0),
            (bits(-0.5), 0, 0),
            (bits(1.5), 2, 2),
            (bits(2.5), 2, 2),
            (bits(2147483647.0), 0x7FFFFFFF, 0x7FFFFFFF),
            (bits(2147483647.5), IND32, 0x80000000),
            (bits(2147483646.5), 0x7FFFFFFE, 0x7FFFFFFE),
            (bits(2147483648.0), IND32, 0x80000000),
            (bits(-2147483648.0), IND32, 0xFFFFFFFF80000000),
            (bits(-2147483648.5), IND32, 0xFFFFFFFF80000000),
            (bits(-2147483649.5), IND32, 0xFFFFFFFF7FFFFFFE),
            (bits(9e18), IND32, 0x7CE66C50E2840000),
            (bits(-9223372036854775808.0), IND32, IND64),
            (bits(9223372036854775808.0), IND32, IND64),
            (bits(1e30), IND32, IND64),
            (bits(-1e30), IND32, IND64),
            (0x7FF4000000000001, IND32, IND64),   # SNaN
            (0x7FF8000000000001, IND32, IND64),   # QNaN
            (0x7FF0000000000000, IND32, IND64),   # +inf
            (0xFFF0000000000000, IND32, IND64),   # -inf
            (0x8000000000000000, 0, 0),           # -0
            (0, 0, 0),                            # +0
            (1, 0, 0),                            # denormal
            (0x8000000000000001, 0, 0),           # -denormal
        ]
        for mod in MODS:
            for value, want32, want64 in vectors:
                with self.subTest(mod=mod.__name__, value=hex(value)):
                    # Upper qword of the source xmm is ignored.
                    m = run(mod, CASE, {1: packd(value, 0x9999999999999999)},
                            {0: SENTINEL})
                    self.assertEqual(m.regs[0], want32)
                    m = run(mod, CASE64, {1: packd(value, 0x9999999999999999)},
                            {0: SENTINEL})
                    self.assertEqual(m.regs[0], want64)
            with self.subTest(mod=mod.__name__, op="l1"):
                # L=1 executes identically natively.
                m = run(mod, [0xC5, 0xFF, 0x2D, 0xC1],
                        {1: packd(bits(-3.5), 0)}, {0: SENTINEL})
                self.assertEqual(m.regs[0], 0xFFFFFFFC)
                m = run(mod, [0xC4, 0xE1, 0xFF, 0x2D, 0xC1],
                        {1: packd(bits(-3.5), 0)}, {0: SENTINEL})
                self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFC)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                m = run(mod, [0xC4, 0x41, 0x7B, 0x2D, 0xCA],
                        {10: packd(bits(-43.5), 0)}, {9: SENTINEL})
                self.assertEqual(m.regs[9], 0xFFFFFFD4)
                m = run(mod, [0xC4, 0x41, 0xFB, 0x2D, 0xCA],
                        {10: packd(bits(-43.5), 0)}, {9: SENTINEL})
                self.assertEqual(m.regs[9], 0xFFFFFFFFFFFFFFD4)
            with self.subTest(mod=mod.__name__, op="mem"):
                # Memory source is 8 bytes only; the qword
                # above it in memory is not read.
                m = run(mod, [0xC5, 0xFB, 0x2D, 0x40, 0x10],
                        {}, {0: 0x1000},
                        {0x1010: packd(bits(-3.5), 0xFEEDFACE12345678)})
                self.assertEqual(m.regs[0], 0xFFFFFFFC)
                m = run(mod, [0xC4, 0xE1, 0xFB, 0x2D, 0x40, 0xF0],
                        {}, {0: 0x1000},
                        {0x0FF0: packd(bits(-3.5), 0xFEEDFACE12345678)})
                self.assertEqual(m.regs[0], 0xFFFFFFFFFFFFFFFC)


if __name__ == "__main__":
    unittest.main()

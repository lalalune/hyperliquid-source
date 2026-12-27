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


# vcvtpd2ps xmm3, xmm2 (canonical 2-byte VEX)
CASE = [0xC5, 0xF9, 0x5A, 0xDA]


def pack64(values):
    return sum((v & 0xFFFFFFFFFFFFFFFF) << (64 * i)
               for i, v in enumerate(values))


# Native vectors (default MXCSR round-to-nearest-even):
# (double0, double1, single0, single1); dest bits 127:64
# are zeroed.  Covers exact values, normal ties to even,
# overflow at and below the tie to infinity, denormal
# underflow ties to even, min normal, signed zero, inf,
# and sNaN/qNaN payload truncation with quieting.
VECTORS = [
    (0x3FF0000000000000, 0xC000000000000000, 0x3F800000, 0xC0000000),
    (0x3FF0000010000000, 0x3FF0000030000000, 0x3F800000, 0x3F800002),
    (0x3FF0000020000000, 0xBFF0000010000000, 0x3F800001, 0xBF800000),
    (0x47EFFFFFE0000000, 0x47EFFFFFEFFFFFFF, 0x7F7FFFFF, 0x7F7FFFFF),
    (0x47EFFFFFF0000000, 0xC7EFFFFFF0000000, 0x7F800000, 0xFF800000),
    (0x47F0000000000000, 0x7FEFFFFFFFFFFFFF, 0x7F800000, 0x7F800000),
    (0x3690000000000000, 0x36A0000000000000, 0x00000000, 0x00000001),
    (0x36A8000000000000, 0x36B4000000000000, 0x00000002, 0x00000002),
    (0x36BC000000000000, 0xB6A8000000000000, 0x00000004, 0x80000002),
    (0x3810000000000000, 0x380FFFFFE0000000, 0x00800000, 0x00800000),
    (0x0000000000000001, 0x8000000000000000, 0x00000000, 0x80000000),
    (0x7FF0000000000000, 0xFFF0000000000000, 0x7F800000, 0xFF800000),
    (0x7FF0000000000001, 0x7FF8000000000001, 0x7FC00000, 0x7FC00000),
    (0x7FF4000000000000, 0xFFF4000000000000, 0x7FE00000, 0xFFE00000),
    (0x7FFFFFFFFFFFFFFF, 0x7FF0000020000000, 0x7FFFFFFF, 0x7FC00001),
    (0x400921FB54442D18, 0x3E70000000000000, 0x40490FDB, 0x33800000),
]


class DecodeTests(unittest.TestCase):
    def test_decode(self):
        for mod in MODS:
            with self.subTest(mod=mod.__name__):
                row = dec(mod, CASE)
                self.assertEqual((row.op, row.a, row.b, row.cc, row.size),
                                 ("vcvtpd2ps", ("x", 3), ("x", 2), None, 4))
                # 3-byte VEX form, W=0 and W=1 (W ignored, native)
                for raw in ([0xC4, 0xE1, 0x79, 0x5A, 0xDA],
                            [0xC4, 0xE1, 0xF9, 0x5A, 0xDA]):
                    row = dec(mod, raw)
                    self.assertEqual((row.op, row.a, row.b, row.size),
                                     ("vcvtpd2ps", ("x", 3), ("x", 2), 5))
                # vcvtpd2ps xmm11, xmm2 via 2-byte VEX.R
                row = dec(mod, [0xC5, 0x79, 0x5A, 0xDA])
                self.assertEqual((row.a, row.b), (("x", 11), ("x", 2)))
                # vcvtpd2ps xmm11, xmm9 via 3-byte VEX.R/VEX.B
                row = dec(mod, [0xC4, 0x41, 0x79, 0x5A, 0xD9])
                self.assertEqual((row.a, row.b, row.size),
                                 (("x", 11), ("x", 9), 5))
                # Memory source, disp8 unscaled
                row = dec(mod, [0xC5, 0xF9, 0x5A, 0x58, 0x10])
                self.assertEqual((row.op, row.a, row.b[0], row.b[4],
                                  row.size),
                                 ("vcvtpd2ps", ("x", 3), "m", 16, 5))
                row = dec(mod, [0xC5, 0xF9, 0x5A, 0x58, 0xF0])
                self.assertEqual((row.b[0], row.b[4]), ("m", -16))
                # L=1 (256-bit form), vvvv other than 1111
                # (#UD native), m-mmmm 0F38/0F3A/none (#UD
                # native), legacy prefix or REX before VEX,
                # EVEX
                for raw in ([0xC5, 0xFD, 0x5A, 0xDA],
                            [0xC4, 0xE1, 0x7D, 0x5A, 0xDA],
                            [0xC5, 0xF1, 0x5A, 0xDA],
                            [0xC4, 0xE1, 0x71, 0x5A, 0xDA],
                            [0xC4, 0xE2, 0x79, 0x5A, 0xDA],
                            [0xC4, 0xE3, 0x79, 0x5A, 0xDA],
                            [0xC4, 0xE0, 0x79, 0x5A, 0xDA],
                            [0x66, 0xC5, 0xF9, 0x5A, 0xDA],
                            [0xF2, 0xC5, 0xF9, 0x5A, 0xDA],
                            [0x48, 0xC5, 0xF9, 0x5A, 0xDA],
                            [0x62, 0xF1, 0x7D, 0x08, 0x5A, 0xDA]):
                    with self.assertRaises(mod.EvidenceError):
                        dec(mod, raw)
                # pp none/F2/F3 and other opcodes are other
                # instructions, never vcvtpd2ps
                for raw in ([0xC5, 0xF8, 0x5A, 0xDA],
                            [0xC5, 0xFA, 0x5A, 0xDA],
                            [0xC5, 0xFB, 0x5A, 0xDA],
                            [0xC4, 0xE1, 0x78, 0x5A, 0xDA],
                            [0xC5, 0xF9, 0x5B, 0xDA]):
                    try:
                        self.assertNotEqual(dec(mod, raw).op, "vcvtpd2ps")
                    except mod.EvidenceError:
                        pass

    def test_execute(self):
        for mod in MODS:
            for d0, d1, s0, s1 in VECTORS:
                with self.subTest(mod=mod.__name__, d0=hex(d0)):
                    m = run(mod, CASE,
                            {2: pack64([d0, d1]), 3: (1 << 128) - 1})
                    self.assertEqual(m.xmm[3], s0 | s1 << 32)
                    self.assertEqual(m.xmm[2], pack64([d0, d1]))
            with self.subTest(mod=mod.__name__, op="mem"):
                d0, d1, s0, s1 = VECTORS[15]
                m = run(mod, [0xC5, 0xF9, 0x5A, 0x58, 0x10],
                        {3: (1 << 128) - 1}, {0: 0x1000},
                        {0x1010: pack64([d0, d1])})
                self.assertEqual(m.xmm[3], s0 | s1 << 32)
            with self.subTest(mod=mod.__name__, op="high-regs"):
                d0, d1, s0, s1 = VECTORS[12]
                m = run(mod, [0xC4, 0x41, 0x79, 0x5A, 0xD9],
                        {9: pack64([d0, d1]), 11: (1 << 128) - 1})
                self.assertEqual(m.xmm[11], s0 | s1 << 32)
            with self.subTest(mod=mod.__name__, op="w1"):
                d0, d1, s0, s1 = VECTORS[0]
                m = run(mod, [0xC4, 0xE1, 0xF9, 0x5A, 0xDA],
                        {2: pack64([d0, d1])})
                self.assertEqual(m.xmm[3], s0 | s1 << 32)
            with self.subTest(mod=mod.__name__, op="alias"):
                # vcvtpd2ps xmm2, xmm2
                d0, d1, s0, s1 = VECTORS[1]
                m = run(mod, [0xC5, 0xF9, 0x5A, 0xD2],
                        {2: pack64([d0, d1])})
                self.assertEqual(m.xmm[2], s0 | s1 << 32)


if __name__ == "__main__":
    unittest.main()

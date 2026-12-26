import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import book_peer_links_115 as book  # noqa: E402

VA = 0x1000
MODULES = (bole, book)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def run(mod, code, xmm0=0, xmm1=0, rcx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[1] = rcx
    emu.xmm = [0] * 16
    emu.xmm[0] = xmm0
    emu.xmm[1] = xmm1
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class ScalarConvertTests(unittest.TestCase):
    def test_decode_forms(self):
        # f3 0f 2a c1 cvtsi2ss / f3 0f 2c c1 cvttss2si /
        # f3 0f 2d c1 cvtss2si / f2 0f 2d c1 cvtsd2si
        for mod in MODULES:
            for code, op in ((bytes.fromhex("f30f2ac1"), "cvtsi2ss"),
                             (bytes.fromhex("f30f2cc1"), "cvttss2si"),
                             (bytes.fromhex("f30f2dc1"), "cvtss2si"),
                             (bytes.fromhex("f20f2dc1"), "cvtsd2si")):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size), (op, 4, 4))
            # REX.W forms widen to 64 bits.
            row = decode(mod, bytes.fromhex("f3480f2ac1"))
            self.assertEqual((row.op, row.width, row.size),
                             ("cvtsi2ss", 8, 5))
            row = decode(mod, bytes.fromhex("f3480f2dc1"))
            self.assertEqual((row.op, row.width, row.size),
                             ("cvtss2si", 8, 5))
            # Sibling double forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("f20f2ac1")).op,
                             "cvtsi2sd")
            self.assertEqual(decode(mod, bytes.fromhex("f20f2cc1")).op,
                             "cvttsd2si")

    def test_cvtsi2ss_execution(self):
        upper = 0xA5A5A5A5 << 96 | 0x12345678 << 32
        for mod in MODULES:
            # cvtsi2ss %ecx, %xmm0 with ecx = -3: low dword becomes
            # -3.0f, bits 127:32 are preserved.
            emu, _ = run(mod, bytes.fromhex("f30f2ac1"), xmm0=upper,
                         rcx=0xFFFFFFFD)
            self.assertEqual(emu.xmm[0], upper | f32(-3.0))
            # REX.W source: rcx = 2**40 + 1 rounds to 2**40 in f32.
            emu, _ = run(mod, bytes.fromhex("f3480f2ac1"),
                         rcx=(1 << 40) + 1)
            self.assertEqual(emu.xmm[0], f32(float(1 << 40)))
            # REX.W double-rounding case: 2**62 + 2**38 + 1 sits
            # just above the binary32 midpoint, so direct rounding
            # gives 2**62 + 2**39 (bits (62+127)<<23 | 1); routing
            # through binary64 would land on the midpoint and tie
            # to even one ulp low. Negative counterpart mirrors it.
            emu, _ = run(mod, bytes.fromhex("f3480f2ac1"),
                         rcx=4611686293305294849)
            self.assertEqual(emu.xmm[0], ((62 + 127) << 23) | 1)
            emu, _ = run(mod, bytes.fromhex("f3480f2ac1"),
                         rcx=(-4611686293305294849) & (1 << 64) - 1)
            self.assertEqual(emu.xmm[0],
                             (1 << 31) | ((62 + 127) << 23) | 1)
            # Memory source: f3 0f 2a 01 = cvtsi2ss (%rcx), %xmm0
            emu, _ = run(mod, bytes.fromhex("f30f2a01"), rcx=0x2000,
                         mem={0x2000: 7})
            self.assertEqual(emu.xmm[0], f32(7.0))
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                            and emu.pf and emu.af)

    def test_ss_to_si_truncate_and_round(self):
        for mod in MODULES:
            # cvttss2si truncates toward zero; cvtss2si rounds to
            # nearest even (2.5 -> 2, 3.5 -> 4, -2.5 -> -2).
            emu, _ = run(mod, bytes.fromhex("f30f2cc1"), xmm1=f32(-2.75))
            self.assertEqual(emu.regs[0], (-2) & 0xFFFFFFFF)
            for value, want in ((2.5, 2), (3.5, 4), (-2.5, -2),
                                (2.75, 3)):
                emu, _ = run(mod, bytes.fromhex("f30f2dc1"),
                             xmm1=f32(value))
                self.assertEqual(emu.regs[0], want & 0xFFFFFFFF)
            # Memory source reads only the low doubleword:
            # f3 0f 2c 01 = cvttss2si (%rcx), %eax
            emu, _ = run(mod, bytes.fromhex("f30f2c01"), rcx=0x2000,
                         mem={0x2000: f32(9.9) | (0xFFFFFFFF << 32)})
            self.assertEqual(emu.regs[0], 9)

    def test_sd_to_si_round_and_indefinite(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f20f2dc1"), xmm1=f64(3.5))
            self.assertEqual(emu.regs[0], 4)
            emu, _ = run(mod, bytes.fromhex("f20f2dc1"), xmm1=f64(-3.5))
            self.assertEqual(emu.regs[0], (-4) & 0xFFFFFFFF)
            # NaN and out-of-range yield the indefinite integer.
            for code, xmm1 in ((bytes.fromhex("f30f2cc1"),
                                f32(float("nan"))),
                               (bytes.fromhex("f30f2dc1"),
                                f32(float("inf"))),
                               (bytes.fromhex("f20f2dc1"),
                                f64(3.0e9))):
                emu, _ = run(mod, code, xmm1=xmm1)
                self.assertEqual(emu.regs[0], 0x80000000)
            # REX.W destination keeps the full 64-bit result.
            emu, _ = run(mod, bytes.fromhex("f2480f2dc1"),
                         xmm1=f64(-3.0e9))
            self.assertEqual(emu.regs[0], (-3000000000) & (1 << 64) - 1)


if __name__ == "__main__":
    unittest.main()

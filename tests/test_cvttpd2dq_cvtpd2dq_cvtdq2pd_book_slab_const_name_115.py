import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115 as book  # noqa: E402
import const_name_flow_115 as const  # noqa: E402

VA = 0x1000
MODULES = (book, const)


class Memory:
    def __init__(self):
        self.data = {}

    def read(self, va, n):
        return int.from_bytes(
            bytes(self.data.get(va + i, 0) for i in range(n)), "little")

    def bytes_at(self, va, n):
        return bytes(self.data.get(va + i, 0) for i in range(n))

    def write(self, va, n, val):
        for i in range(n):
            self.data[va + i] = (val >> (8 * i)) & 0xFF


def decode(mod, code):
    blob = code.ljust(16, b"\x90")
    return mod.decode(lambda va, n: blob[va - VA:va - VA + n], VA)


def doubles(*values):
    return sum(struct.unpack("<Q", struct.pack("<d", v))[0] << (64 * i)
               for i, v in enumerate(values))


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


class PackedDoubleInt32ConvertTests(unittest.TestCase):
    def test_decode_forms_and_bare_rejected(self):
        # 66/f2/f3 0f e6 c1 cvttpd2dq/cvtpd2dq/cvtdq2pd xmm0,xmm1
        for mod in MODULES:
            for code, op, width in (
                    (bytes.fromhex("660fe6c1"), "cvttpd2dq", 16),
                    (bytes.fromhex("f20fe6c1"), "cvtpd2dq", 16),
                    (bytes.fromhex("f30fe6c1"), "cvtdq2pd", 8),
                    (bytes.fromhex("660fe601"), "cvttpd2dq", 16),
                    (bytes.fromhex("f30fe601"), "cvtdq2pd", 8)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size),
                                 (op, width, 4))
            # Sibling packed conversion keeps decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660f5ac1")).op,
                             "cvtpd2ps")
            # Bare 0f e6 is invalid; mixed prefixes stay undecodable.
            for code in (bytes.fromhex("0fe6c1"),
                         bytes.fromhex("66f30fe6c1")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_cvttpd2dq_truncates_and_zeroes_upper(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe6c1"),
                         xmm0=(1 << 128) - 1,
                         xmm1=doubles(3.9, -3.9))
            self.assertEqual(emu.xmm[0], 3 | (0xFFFFFFFD << 32))
            self.assertEqual(emu.xmm[1], doubles(3.9, -3.9))

    def test_cvtpd2dq_rounds_half_to_even(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f20fe6c1"),
                         xmm1=doubles(2.5, 3.5))
            self.assertEqual(emu.xmm[0], 2 | (4 << 32))
            emu, _ = run(mod, bytes.fromhex("f20fe6c1"),
                         xmm1=doubles(-2.5, -0.4))
            self.assertEqual(emu.xmm[0], 0xFFFFFFFE)

    def test_invalid_lanes_give_indefinite(self):
        for mod in MODULES:
            for code in ("660fe6c1", "f20fe6c1"):
                emu, _ = run(mod, bytes.fromhex(code),
                             xmm1=doubles(float("nan"), float("inf")))
                self.assertEqual(emu.xmm[0],
                                 0x80000000 | (0x80000000 << 32))
                emu, _ = run(mod, bytes.fromhex(code),
                             xmm1=doubles(2147483648.0, -2147483649.0))
                self.assertEqual(emu.xmm[0],
                                 0x80000000 | (0x80000000 << 32))
            # Truncation keeps -2147483648.9 in range.
            emu, _ = run(mod, bytes.fromhex("660fe6c1"),
                         xmm1=doubles(-2147483648.9, 2147483647.9))
            self.assertEqual(emu.xmm[0], 0x80000000 | (0x7FFFFFFF << 32))

    def test_cvtdq2pd_widens_low_lanes(self):
        for mod in MODULES:
            src = 0xFFFFFFFD | (2147483647 << 32) | (0xDEADBEEF << 64)
            emu, _ = run(mod, bytes.fromhex("f30fe6c1"), xmm1=src)
            self.assertEqual(emu.xmm[0], doubles(-3.0, 2147483647.0))
            # Memory source reads only the low m64.
            emu, _ = run(mod, bytes.fromhex("f30fe601"), rcx=0x2000,
                         mem={0x2000: 7 | (0xFFFFFFF9 << 32)})
            self.assertEqual(emu.xmm[0], doubles(7.0, -7.0))
            # Memory source for the truncating form reads m128.
            emu, _ = run(mod, bytes.fromhex("660fe601"), rcx=0x2000,
                         mem={0x2000: doubles(1.9, -1.9)})
            self.assertEqual(emu.xmm[0], 1 | (0xFFFFFFFF << 32))

    def test_flags_untouched(self):
        for mod in MODULES:
            for code in ("660fe6c1", "f20fe6c1", "f30fe6c1"):
                emu, _ = run(mod, bytes.fromhex(code),
                             xmm1=doubles(1.5, 2.5))
                self.assertTrue(all((emu.cf, emu.zf, emu.sf, emu.of,
                                     emu.pf, emu.af)))


if __name__ == "__main__":
    unittest.main()

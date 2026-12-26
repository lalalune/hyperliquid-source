import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115 as action  # noqa: E402
import consensus_round_floor_115 as consensus  # noqa: E402

VA = 0x1000
MODULES = (consensus, action)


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


def dbits(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def fbits(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def run(mod, code, xmm1=0, rcx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xDEADBEEF00000000] * 16
    emu.regs[1] = rcx
    emu.xmm = [0] * 16
    emu.xmm[1] = xmm1
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class ScalarFloatToIntConvertTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        # f2/f3 0f 2c/2d c1 cvtt/cvtsd2si, cvtt/cvtss2si eax,xmm1
        for mod in MODULES:
            for code, op, width, size in (
                    (bytes.fromhex("f20f2cc1"), "cvttsd2si", 4, 4),
                    (bytes.fromhex("f20f2dc1"), "cvtsd2si", 4, 4),
                    (bytes.fromhex("f30f2cc1"), "cvttss2si", 4, 4),
                    (bytes.fromhex("f30f2dc1"), "cvtss2si", 4, 4),
                    (bytes.fromhex("f20f2d01"), "cvtsd2si", 4, 4),
                    (bytes.fromhex("f30f2c01"), "cvttss2si", 4, 4),
                    (bytes.fromhex("f2480f2dc1"), "cvtsd2si", 8, 5)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size),
                                 (op, width, size))
            # Bare and 66-prefixed 0f 2c/2d are invalid; mixed
            # f2+f3 prefixes stay undecodable, and a 66h prefix
            # alongside f2/f3 (either order) is refused rather
            # than decoded at 16-bit width. MXCSR is not
            # modelled: rounding is fixed nearest-even (the
            # default) and FP exceptions raise nothing.
            for code in (bytes.fromhex("0f2dc1"),
                         bytes.fromhex("660f2dc1"),
                         bytes.fromhex("f2f30f2dc1"),
                         bytes.fromhex("66f20f2dc1"),
                         bytes.fromhex("f2660f2dc1"),
                         bytes.fromhex("66f20f2cc1"),
                         bytes.fromhex("66f30f2dc1"),
                         bytes.fromhex("f3660f2dc1"),
                         bytes.fromhex("66f30f2cc1")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_cvtsd2si_rounds_half_to_even(self):
        for mod in MODULES:
            for value, want in ((2.5, 2), (3.5, 4), (-2.5, 0xFFFFFFFE),
                                (3.9, 4), (-0.4, 0)):
                emu, _ = run(mod, bytes.fromhex("f20f2dc1"),
                             xmm1=dbits(value))
                # 32-bit destination is zero-extended.
                self.assertEqual(emu.regs[0], want)
            # The truncating sibling keeps truncating.
            emu, _ = run(mod, bytes.fromhex("f20f2cc1"),
                         xmm1=dbits(3.9))
            self.assertEqual(emu.regs[0], 3)

    def test_ss_forms_read_low_single_lane(self):
        for mod in MODULES:
            src = fbits(-3.9) | (0xDEADBEEF << 32)
            emu, _ = run(mod, bytes.fromhex("f30f2cc1"), xmm1=src)
            self.assertEqual(emu.regs[0], 0xFFFFFFFD)
            emu, _ = run(mod, bytes.fromhex("f30f2dc1"),
                         xmm1=fbits(2.5))
            self.assertEqual(emu.regs[0], 2)
            # Memory sources read m32 (ss) and m64 (sd).
            emu, _ = run(mod, bytes.fromhex("f30f2c01"), rcx=0x2000,
                         mem={0x2000: fbits(7.9)})
            self.assertEqual(emu.regs[0], 7)
            emu, _ = run(mod, bytes.fromhex("f20f2d01"), rcx=0x2000,
                         mem={0x2000: dbits(-7.5)})
            self.assertEqual(emu.regs[0], 0xFFFFFFF8)

    def test_rex_w_64_bit_destination(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f2480f2dc1"),
                         xmm1=dbits(5000000000.5))
            self.assertEqual(emu.regs[0], 5000000000)
            emu, _ = run(mod, bytes.fromhex("f3480f2cc1"),
                         xmm1=fbits(-5000000000.0))
            self.assertEqual(emu.regs[0], (-5000000000) & (1 << 64) - 1)

    def test_invalid_and_out_of_range_give_indefinite(self):
        for mod in MODULES:
            for code, src in (("f20f2dc1", dbits(float("nan"))),
                              ("f20f2dc1", dbits(float("inf"))),
                              ("f30f2cc1", fbits(float("nan"))),
                              ("f30f2dc1", fbits(2147483648.0))):
                emu, _ = run(mod, bytes.fromhex(code), xmm1=src)
                self.assertEqual(emu.regs[0], 0x80000000)
            # Rounding can push a value out of range; truncating
            # the same value stays in range.
            emu, _ = run(mod, bytes.fromhex("f20f2dc1"),
                         xmm1=dbits(2147483647.6))
            self.assertEqual(emu.regs[0], 0x80000000)
            emu, _ = run(mod, bytes.fromhex("f20f2cc1"),
                         xmm1=dbits(-2147483648.9))
            self.assertEqual(emu.regs[0], 0x80000000)
            emu, _ = run(mod, bytes.fromhex("f2480f2dc1"),
                         xmm1=dbits(float("nan")))
            self.assertEqual(emu.regs[0], 1 << 63)

    def test_flags_and_source_untouched(self):
        for mod in MODULES:
            src = dbits(1.5)
            emu, _ = run(mod, bytes.fromhex("f20f2dc1"), xmm1=src)
            self.assertEqual(emu.xmm[1], src)
            self.assertTrue(all((emu.cf, emu.zf, emu.sf, emu.of,
                                 emu.pf, emu.af)))


if __name__ == "__main__":
    unittest.main()

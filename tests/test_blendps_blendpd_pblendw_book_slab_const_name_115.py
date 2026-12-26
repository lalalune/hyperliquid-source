import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115 as book  # noqa: E402
import const_name_flow_115 as const  # noqa: E402

VA = 0x1000
MODULES = (book, const)
DST = sum((0xA0 + i) << (16 * i) for i in range(8))
SRC = sum((0xB0 + i) << (16 * i) for i in range(8))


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


def run(mod, code, xmm0=DST, xmm1=SRC, rcx=0, mem=None):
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


def lanes(width, picks):
    return sum((((SRC if pick else DST) >> (width * i))
                & ((1 << width) - 1)) << (width * i)
               for i, pick in enumerate(picks))


class BlendTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        # 66 0f 3a 0c/0d/0e c1 imm8 blendps/blendpd/pblendw xmm0,xmm1
        for mod in MODULES:
            for code, op, imm in (
                    (bytes.fromhex("660f3a0cc105"), "blendps", 5),
                    (bytes.fromhex("660f3a0dc102"), "blendpd", 2),
                    (bytes.fromhex("660f3a0ec1a5"), "pblendw", 0xA5),
                    (bytes.fromhex("660f3a0c0105"), "blendps", 5)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size, row.target),
                                 (op, 16, 6, imm))
            # Sibling lane shuffle keeps decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660fc6c1e4")).op,
                             "shufpd")
            # Bare/f2/f3 0f 3a forms are invalid encodings.
            for code in (bytes.fromhex("0f3a0cc105"),
                         bytes.fromhex("f20f3a0cc105"),
                         bytes.fromhex("f30f3a0ec1a5"),
                         bytes.fromhex("66f30f3a0cc105")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_blendps_selects_32bit_lanes(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a0cc105"))
            self.assertEqual(emu.xmm[0], lanes(32, (1, 0, 1, 0)))
            self.assertEqual(emu.xmm[1], SRC)
            emu, _ = run(mod, bytes.fromhex("660f3a0cc10f"))
            self.assertEqual(emu.xmm[0], SRC)
            emu, _ = run(mod, bytes.fromhex("660f3a0cc100"))
            self.assertEqual(emu.xmm[0], DST)

    def test_blendpd_selects_64bit_lanes_ignoring_high_imm(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a0dc102"))
            self.assertEqual(emu.xmm[0], lanes(64, (0, 1)))
            # imm8[7:2] are ignored: 0xFD selects like 0x01.
            emu, _ = run(mod, bytes.fromhex("660f3a0dc1fd"))
            self.assertEqual(emu.xmm[0], lanes(64, (1, 0)))

    def test_pblendw_selects_16bit_lanes(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a0ec1a5"))
            self.assertEqual(
                emu.xmm[0],
                lanes(16, (1, 0, 1, 0, 0, 1, 0, 1)))
            emu, _ = run(mod, bytes.fromhex("660f3a0ec1ff"))
            self.assertEqual(emu.xmm[0], SRC)

    def test_memory_source(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a0c0105"),
                         rcx=0x2000, mem={0x2000: SRC})
            self.assertEqual(emu.xmm[0], lanes(32, (1, 0, 1, 0)))
            emu, _ = run(mod, bytes.fromhex("660f3a0e01a5"),
                         rcx=0x2000, mem={0x2000: SRC})
            self.assertEqual(
                emu.xmm[0],
                lanes(16, (1, 0, 1, 0, 0, 1, 0, 1)))

    def test_flags_untouched(self):
        for mod in MODULES:
            for code in ("660f3a0cc105", "660f3a0dc102",
                         "660f3a0ec1a5"):
                emu, _ = run(mod, bytes.fromhex(code))
                self.assertTrue(all((emu.cf, emu.zf, emu.sf, emu.of,
                                     emu.pf, emu.af)))


if __name__ == "__main__":
    unittest.main()

import pathlib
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


def lanes(values, size):
    return sum((v & ((1 << (8 * size)) - 1)) << (8 * size * i)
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


class SignedSaturatingTests(unittest.TestCase):
    def test_decode_forms_and_bare_mmx_rejected(self):
        # 66 0f ec/ed/e8/e9 c1 paddsb/paddsw/psubsb/psubsw xmm0,xmm1
        for mod in MODULES:
            for code, op in ((bytes.fromhex("660fecc1"), "paddsb"),
                             (bytes.fromhex("660fedc1"), "paddsw"),
                             (bytes.fromhex("660fe8c1"), "psubsb"),
                             (bytes.fromhex("660fe9c1"), "psubsw"),
                             (bytes.fromhex("660fec01"), "paddsb")):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width), (op, 16))
            self.assertEqual(decode(mod, bytes.fromhex("660fecc1")).size, 4)
            # Sibling packed forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660f63c1")).op,
                             "packsswb")
            self.assertEqual(decode(mod, bytes.fromhex("660f68c1")).op,
                             "punpckhbw")
            # Bare 0f ec/e8 is the MMX form; there are no MM registers.
            for code in (bytes.fromhex("0fecc1"), bytes.fromhex("0fe8c1")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_paddsb_clamps_both_ends(self):
        left = lanes([127, 100, -128, -100, 0, 1, -1, 64] * 2, 1)
        right = lanes([1, 100, -1, -100, 0, -1, -1, 63] * 2, 1)
        want = lanes([127, 127, -128, -128, 0, 0, -2, 127] * 2, 1)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fecc1"), left, right)
            self.assertEqual(emu.xmm[0], want)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                            and emu.pf and emu.af)
            self.assertEqual(emu.xmm[1], right)

    def test_paddsw_clamps_both_ends(self):
        left = lanes([32767, 30000, -32768, -30000, 0, 12345, -1, 16384], 2)
        right = lanes([1, 30000, -1, -30000, -5, -12345, -1, 16383], 2)
        want = lanes([32767, 32767, -32768, -32768, -5, 0, -2, 32767], 2)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fedc1"), left, right)
            self.assertEqual(emu.xmm[0], want)

    def test_psubsb_clamps_both_ends(self):
        left = lanes([-128, -100, 127, 100, 0, 1, -1, -64] * 2, 1)
        right = lanes([1, 100, -1, -100, 0, -1, 1, 64] * 2, 1)
        want = lanes([-128, -128, 127, 127, 0, 2, -2, -128] * 2, 1)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe8c1"), left, right)
            self.assertEqual(emu.xmm[0], want)

    def test_psubsw_memory_source(self):
        # 66 0f e9 01 psubsw xmm0, [rcx]
        left = lanes([-32768, 32767, 100, -100, 0, 1, -1, 20000], 2)
        right = lanes([1, -1, 200, -200, 5, -1, 1, -20000], 2)
        want = lanes([-32768, 32767, -100, 100, -5, 2, -2, 32767], 2)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe901"), left, 0,
                         rcx=0x2000, mem={0x2000: right})
            self.assertEqual(emu.xmm[0], want)


if __name__ == "__main__":
    unittest.main()

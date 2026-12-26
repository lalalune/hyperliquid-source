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
    return sum(v << (8 * size * i) for i, v in enumerate(values))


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


class PavgbPavgwTests(unittest.TestCase):
    def test_decode_forms_and_bare_mmx_rejected(self):
        # 66 0f e0 c1 pavgb xmm0,xmm1 / 66 0f e3 c1 pavgw xmm0,xmm1
        for mod in MODULES:
            for code, op in ((bytes.fromhex("660fe0c1"), "pavgb"),
                             (bytes.fromhex("660fe3c1"), "pavgw"),
                             (bytes.fromhex("660fe001"), "pavgb")):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width), (op, 16))
            self.assertEqual(decode(mod, bytes.fromhex("660fe0c1")).size, 4)
            # Sibling packed forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660f63c1")).op,
                             "packsswb")
            self.assertEqual(decode(mod, bytes.fromhex("660f68c1")).op,
                             "punpckhbw")
            # Bare 0f e0/e3 is the MMX form; there are no MM registers.
            for code in (bytes.fromhex("0fe0c1"), bytes.fromhex("0fe3c1")):
                with self.assertRaises(Exception):
                    decode(mod, code)
            # A REP/REPNE prefix on either side of 66 is the #UD form.
            for code in (bytes.fromhex("f2660fe0c1"), bytes.fromhex("f3660fe3c1"),
                         bytes.fromhex("66f20fe0c1"), bytes.fromhex("66f30fe3c1")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_pavgb_rounding_lanes(self):
        # (a + b + 1) >> 1 per unsigned byte: odd sums round up.
        left = lanes([0, 1, 2, 255, 254, 100, 0x80, 0x7F] * 2, 1)
        right = lanes([0, 0, 3, 255, 255, 101, 0x80, 0x80] * 2, 1)
        want = lanes([0, 1, 3, 255, 255, 101, 0x80, 0x80] * 2, 1)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe0c1"), left, right)
            self.assertEqual(emu.xmm[0], want)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                            and emu.pf and emu.af)

    def test_pavgw_rounding_lanes(self):
        left = lanes([0, 1, 0xFFFF, 0xFFFE, 0x8000, 1000, 2, 0x1234], 2)
        right = lanes([0, 0, 0xFFFF, 0xFFFF, 0x8000, 1001, 3, 0x1235], 2)
        want = lanes([0, 1, 0xFFFF, 0xFFFF, 0x8000, 1001, 3, 0x1235], 2)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe3c1"), left, right)
            self.assertEqual(emu.xmm[0], want)

    def test_memory_source(self):
        # 66 0f e3 01 pavgw xmm0, [rcx]
        left = lanes([10] * 8, 2)
        right = lanes([11] * 8, 2)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe301"), left, 0,
                         rcx=0x2000, mem={0x2000: right})
            self.assertEqual(emu.xmm[0], lanes([11] * 8, 2))

    def test_destination_only_lane_source_unchanged(self):
        left = lanes([200] * 16, 1)
        right = lanes([100] * 16, 1)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe0c1"), left, right)
            self.assertEqual(emu.xmm[0], lanes([150] * 16, 1))
            self.assertEqual(emu.xmm[1], right)


if __name__ == "__main__":
    unittest.main()

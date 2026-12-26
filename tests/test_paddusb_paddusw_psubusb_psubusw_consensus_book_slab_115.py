import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115 as book  # noqa: E402
import consensus_round_floor_115 as consensus  # noqa: E402

VA = 0x1000
MODULES = (consensus, book)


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


class UnsignedSaturatingTests(unittest.TestCase):
    def test_decode_forms_and_bare_mmx_rejected(self):
        # 66 0f dc/dd/d8/d9 c1 paddusb/paddusw/psubusb/psubusw xmm0,xmm1
        for mod in MODULES:
            for code, op in ((bytes.fromhex("660fdcc1"), "paddusb"),
                             (bytes.fromhex("660fddc1"), "paddusw"),
                             (bytes.fromhex("660fd8c1"), "psubusb"),
                             (bytes.fromhex("660fd9c1"), "psubusw"),
                             (bytes.fromhex("660fdc01"), "paddusb")):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width), (op, 16))
            self.assertEqual(decode(mod, bytes.fromhex("660fdcc1")).size, 4)
            # Sibling saturating pack forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("660f67c1")).op,
                             "packuswb")
            self.assertEqual(decode(mod, bytes.fromhex("660f63c1")).op,
                             "packsswb")
            # Bare 0f dc/d8 is the MMX form; there are no MM registers.
            for code in (bytes.fromhex("0fdcc1"), bytes.fromhex("0fd8c1")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_paddusb_clamps_high(self):
        left = lanes([255, 200, 128, 100, 0, 1, 254, 64] * 2, 1)
        right = lanes([1, 100, 127, 100, 0, 254, 1, 63] * 2, 1)
        want = lanes([255, 255, 255, 200, 0, 255, 255, 127] * 2, 1)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fdcc1"), left, right)
            self.assertEqual(emu.xmm[0], want)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                            and emu.pf and emu.af)
            self.assertEqual(emu.xmm[1], right)

    def test_paddusw_clamps_high(self):
        left = lanes([65535, 60000, 32768, 30000, 0, 12345, 65534, 16384], 2)
        right = lanes([1, 10000, 32767, 30000, 5, 12345, 1, 16383], 2)
        want = lanes([65535, 65535, 65535, 60000, 5, 24690, 65535, 32767], 2)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fddc1"), left, right)
            self.assertEqual(emu.xmm[0], want)

    def test_psubusb_clamps_low(self):
        left = lanes([0, 100, 255, 100, 0, 1, 254, 64] * 2, 1)
        right = lanes([1, 200, 1, 100, 0, 2, 255, 63] * 2, 1)
        want = lanes([0, 0, 254, 0, 0, 0, 0, 1] * 2, 1)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fd8c1"), left, right)
            self.assertEqual(emu.xmm[0], want)

    def test_psubusw_memory_source(self):
        # 66 0f d9 01 psubusw xmm0, [rcx]
        left = lanes([0, 65535, 100, 30000, 0, 1, 65534, 20000], 2)
        right = lanes([1, 1, 200, 10000, 5, 2, 65535, 20000], 2)
        want = lanes([0, 65534, 0, 20000, 0, 0, 0, 0], 2)
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fd901"), left, 0,
                         rcx=0x2000, mem={0x2000: right})
            self.assertEqual(emu.xmm[0], want)


if __name__ == "__main__":
    unittest.main()

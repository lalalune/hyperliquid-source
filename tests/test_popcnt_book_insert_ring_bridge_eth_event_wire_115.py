import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115 as book  # noqa: E402
import bridge_eth_event_wire_115 as bridge  # noqa: E402

VA = 0x1000
FULL = (1 << 64) - 1
MODULES = (book, bridge)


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


def run(mod, code, rcx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[0] = FULL
    emu.regs[1] = rcx
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 8, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.af = True
    emu.step(row)
    return emu, row


class PopcntTests(unittest.TestCase):
    def test_decode_widths(self):
        # f3 0f b8 c1 / 66 f3 0f b8 c1 / f3 48 0f b8 c1
        for mod in MODULES:
            for code, width, size in ((bytes.fromhex("f30fb8c1"), 4, 4),
                                      (bytes.fromhex("66f30fb8c1"), 2, 5),
                                      (bytes.fromhex("f3480fb8c1"), 8, 5)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size),
                                 ("popcnt", width, size))

    def test_dword_counts_and_clears_flags_and_upper(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f30fb8c1"), rcx=0xF0F0F0F0)
            self.assertEqual(emu.regs[0], 16)
            self.assertFalse(emu.cf or emu.zf or emu.sf or emu.of
                             or emu.pf or emu.af)

    def test_word_form_preserves_upper_bits(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("66f30fb8c1"),
                         rcx=0xFFFF0000FFFF)
            self.assertEqual(emu.regs[0], (FULL & ~0xFFFF) | 16)

    def test_qword_and_zero_source(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f3480fb8c1"), rcx=FULL)
            self.assertEqual(emu.regs[0], 64)
            self.assertFalse(emu.zf)
            emu, _ = run(mod, bytes.fromhex("f30fb8c1"), rcx=0)
            self.assertEqual(emu.regs[0], 0)
            self.assertTrue(emu.zf)
            self.assertFalse(emu.cf or emu.of or emu.sf or emu.pf or emu.af)

    def test_memory_source_and_bare_form_refused(self):
        for mod in MODULES:
            # f3 0f b8 01 = popcnt (%rcx), %eax
            emu, _ = run(mod, bytes.fromhex("f30fb801"), rcx=0x2000,
                         mem={0x2000: 0x80000001})
            self.assertEqual(emu.regs[0], 2)
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("0fb8c1"))
            # Sibling F3 forms keep decoding as before.
            self.assertEqual(decode(mod, bytes.fromhex("f30fbcc1")).op,
                             "tzcnt")
            self.assertEqual(decode(mod, bytes.fromhex("f30fbdc1")).op,
                             "lzcnt")


if __name__ == "__main__":
    unittest.main()

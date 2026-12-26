import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_clear_115 as clear  # noqa: E402
import book_peer_links_115 as links  # noqa: E402

VA = 0x1000
MODULES = (clear, links)
DST = 0xA3A2A1A0
SRC = 0xB3B2B1B0


def lanes(base, *vals):
    return sum(((base + i) if v is None else v) << (32 * i)
               for i, v in enumerate(vals))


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


def run(mod, code, rcx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xDEADBEEF00000000] * 16
    emu.regs[1] = rcx
    emu.xmm = [0] * 16
    emu.xmm[0] = lanes(DST, None, None, None, None)
    emu.xmm[1] = lanes(SRC, None, None, None, None)
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 4, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class InsertExtractTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            for code, op, imm, width in (
                    (bytes.fromhex("660f3a21c16a"), "insertps", 0x6A, 16),
                    (bytes.fromhex("660f3a17c802"), "extractps", 2, 4),
                    (bytes.fromhex("660f3a2101e1"), "insertps", 0xE1, 16),
                    (bytes.fromhex("660f3a170103"), "extractps", 3, 4)):
                row = decode(mod, code)
                self.assertEqual((row.op, row.width, row.size, row.target),
                                 (op, width, 6, imm))
            self.assertEqual(decode(mod, bytes.fromhex("660fc6c1e4")).op,
                             "shufpd")
            for code in (bytes.fromhex("0f3a21c16a"),
                         bytes.fromhex("f20f3a21c16a"),
                         bytes.fromhex("f30f3a17c802"),
                         bytes.fromhex("66f30f3a21c16a"),
                         bytes.fromhex("660f3a99c100")):
                with self.assertRaises(Exception):
                    decode(mod, code)

    def test_insertps_lane_select_and_zero_mask(self):
        for mod in MODULES:
            # imm 0x6A: src lane 1 -> dst lane 2, zero lanes 1 and 3.
            emu, _ = run(mod, bytes.fromhex("660f3a21c16a"))
            self.assertEqual(emu.xmm[0],
                             lanes(DST, None, 0, SRC + 1, 0))
            self.assertEqual(emu.xmm[1], lanes(SRC, None, None, None, None))
            # imm 0xE0: src lane 3 -> dst lane 2, no zeroing.
            emu, _ = run(mod, bytes.fromhex("660f3a21c1e0"))
            self.assertEqual(emu.xmm[0],
                             lanes(DST, None, None, SRC + 3, None))
            # Zero mask can clear the lane just inserted (imm 0x01).
            emu, _ = run(mod, bytes.fromhex("660f3a21c101"))
            self.assertEqual(emu.xmm[0], lanes(DST, 0, None, None, None))

    def test_insertps_memory_source_ignores_count_s(self):
        for mod in MODULES:
            # imm 0xE1: memory dword -> dst lane 2, zero lane 0;
            # count_s bits do not shift the memory source.
            emu, _ = run(mod, bytes.fromhex("660f3a2101e1"),
                         rcx=0x2000, mem={0x2000: 0xCAFEBABE})
            self.assertEqual(emu.xmm[0],
                             lanes(DST, 0, None, 0xCAFEBABE, None))

    def test_extractps_register_zero_extends(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a17c802"))
            self.assertEqual(emu.regs[0], SRC + 2)
            # imm8[7:2] ignored: 0xFD extracts lane 1.
            emu, _ = run(mod, bytes.fromhex("660f3a17c8fd"))
            self.assertEqual(emu.regs[0], SRC + 1)
            self.assertEqual(emu.xmm[1], lanes(SRC, None, None, None, None))

    def test_extractps_memory_destination(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f3a170103"), rcx=0x2000)
            self.assertEqual(emu.memory.read(0x2000, 4), DST + 3)

    def test_flags_untouched(self):
        for mod in MODULES:
            for code in ("660f3a21c16a", "660f3a17c802"):
                emu, _ = run(mod, bytes.fromhex(code))
                self.assertTrue(all((emu.cf, emu.zf, emu.sf, emu.of,
                                     emu.pf, emu.af)))


if __name__ == "__main__":
    unittest.main()

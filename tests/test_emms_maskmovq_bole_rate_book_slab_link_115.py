import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as bole  # noqa: E402
import book_slab_link_115 as slab  # noqa: E402

VA = 0x1000
MODULES = (bole, slab)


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


def run(mod, code, rdi=0x2000, xmm1=0, xmm2=0, preset=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[7] = rdi
    emu.xmm = [0xA5] * 16
    emu.xmm[1] = xmm1
    emu.xmm[2] = xmm2
    emu.memory = Memory()
    emu.memory.write(0x1FF8, 8, preset)
    emu.memory.write(0x2000, 8, preset)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class EmmsMaskmovqTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("0f77"))
            self.assertEqual((row.op, row.width, row.size), ("emms", 8, 2))
            # maskmovq mm1, mm2 (source mm1, mask mm2)
            row = decode(mod, bytes.fromhex("0ff7ca"))
            self.assertEqual((row.op, row.width, row.size),
                             ("maskmovq", 8, 3))
            self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))
            # 66 0F F7 is MASKMOVDQU; F2/F3/REX forms and a memory
            # mask operand stay rejected in this model
            for code in ("660f77", "f20f77", "f30f77", "480f77",
                         "660ff7ca", "f20ff7ca", "f30ff7ca", "480ff7ca",
                         "0ff70a"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # siblings still decode
            self.assertEqual(decode(mod, bytes.fromhex("0faef8")).op,
                             "sfence")
            self.assertEqual(decode(mod, bytes.fromhex("0f7f0a")).op,
                             "movx")

    def test_maskmovq_selected_bytes_only(self):
        source = 0x0807060504030201
        # select bytes 0, 2, 5, 7 via their mask sign bits
        mask = sum(0x80 << (8 * i) for i in (0, 2, 5, 7))
        preset = 0xAAAAAAAAAAAAAAAA
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0ff7ca"), xmm1=source,
                         xmm2=mask, preset=preset)
            expected = bytearray(preset.to_bytes(8, "little"))
            for i in (0, 2, 5, 7):
                expected[i] = (source >> (8 * i)) & 0xFF
            self.assertEqual(emu.memory.read(0x2000, 8),
                             int.from_bytes(expected, "little"))
            self.assertEqual(emu.memory.read(0x1FF8, 8), preset)
            self.assertEqual(emu.memory.read(0x2008, 8), 0)
            self.assertEqual((emu.xmm[1], emu.xmm[2]), (source, mask))
            self.assertEqual(emu.regs[7], 0x2000)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_maskmovq_none_and_all_and_emms_noop(self):
        preset = 0x1122334455667788
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0ff7ca"),
                         xmm1=0xFFFFFFFFFFFFFFFF, xmm2=0, preset=preset)
            self.assertEqual(emu.memory.read(0x2000, 8), preset)
            emu, _ = run(mod, bytes.fromhex("0ff7ca"),
                         xmm1=0x0123456789ABCDEF,
                         xmm2=0x8080808080808080, preset=preset)
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0x0123456789ABCDEF)
            # only the low 64 bits of source/mask take part
            emu, _ = run(mod, bytes.fromhex("0ff7ca"),
                         xmm1=(0xFF << 64) | 0x2A,
                         xmm2=(0xFF << 64) | 0x80, preset=preset)
            self.assertEqual(emu.memory.read(0x2000, 1), 0x2A)
            self.assertEqual(emu.memory.read(0x2001, 7),
                             preset >> 8)
            emu, _ = run(mod, bytes.fromhex("0f77"), xmm1=5, xmm2=6,
                         preset=preset)
            self.assertEqual(emu.memory.read(0x2000, 8), preset)
            self.assertEqual((emu.xmm[1], emu.xmm[2]), (5, 6))
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115 as ring  # noqa: E402
import book_slab_link_115 as slab  # noqa: E402

VA = 0x1000
MODULES = (ring, slab)
# words [0x1111, 0x2222, 0x3333, 0x4444] little-endian
SRC = 0x4444333322221111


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


def run(mod, code, rdx=0, xmm=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[2] = rdx
    emu.xmm = [0xA5] * 16
    for index, value in (xmm or {}).items():
        emu.xmm[index] = value
    emu.memory = Memory()
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class PshufwTests(unittest.TestCase):
    def test_decode_forms_and_siblings(self):
        for mod in MODULES:
            # pshufw mm1, mm2, 0x1b ; pshufw mm1, [rdx], 0xe4
            row = decode(mod, bytes.fromhex("0f70ca1b"))
            self.assertEqual((row.op, row.width, row.size, row.target),
                             ("pshufw", 8, 4, 0x1B))
            row = decode(mod, bytes.fromhex("0f700ae4"))
            self.assertEqual((row.op, row.width, row.size, row.target),
                             ("pshufw", 8, 4, 0xE4))
            # disp8 form: pshufw mm1, [rdx+8], 0x00
            row = decode(mod, bytes.fromhex("0f704a0800"))
            self.assertEqual((row.op, row.size), ("pshufw", 5))
            # siblings still decode; F3 (PSHUFHW) stays undecodable
            self.assertEqual(decode(mod, bytes.fromhex("f20f70ca1b")).op,
                             "pshuflw")
            self.assertEqual(decode(mod, bytes.fromhex("660f70ca1b")).op,
                             "pshufd")
            with self.assertRaises(mod.EvidenceError):
                decode(mod, bytes.fromhex("f30f70ca1b"))

    def test_execute_register_source(self):
        for mod in MODULES:
            # imm 0x1b selects words [3, 2, 1, 0] (full reverse)
            emu, _ = run(mod, bytes.fromhex("0f70ca1b"),
                         xmm={1: 0xDEAD << 64, 2: SRC | (0xBEEF << 64)})
            self.assertEqual(emu.xmm[1],
                             (0xDEAD << 64) | 0x1111222233334444)
            # imm 0xe4 is the identity shuffle
            emu, _ = run(mod, bytes.fromhex("0f70cae4"), xmm={2: SRC})
            self.assertEqual(emu.xmm[1] & (1 << 64) - 1, SRC)
            # imm 0x00 broadcasts word 0; flags untouched
            emu, _ = run(mod, bytes.fromhex("0f70ca00"), xmm={2: SRC})
            self.assertEqual(emu.xmm[1] & (1 << 64) - 1,
                             0x1111111111111111)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of)

    def test_rex_does_not_extend_mm_registers(self):
        for mod in MODULES:
            # REX.R (44), REX.B (41) and both (45) must wrap mm1/mm2,
            # not address xmm9/xmm10: MM registers are only 3 bits.
            for rex in ("44", "41", "45"):
                row = decode(mod, bytes.fromhex(rex + "0f70ca1b"))
                self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))
            emu, _ = run(mod, bytes.fromhex("450f70ca1b"),
                         xmm={1: 0xDEAD << 64, 2: SRC,
                              9: 0x9999, 10: 0x8888})
            self.assertEqual(emu.xmm[1],
                             (0xDEAD << 64) | 0x1111222233334444)
            self.assertEqual((emu.xmm[9], emu.xmm[10]), (0x9999, 0x8888))
            # REX.B still extends a memory base: 49 0f70 0a = [r10].
            row = decode(mod, bytes.fromhex("490f700ae4"))
            self.assertEqual(row.b, ("m", 10, None, 1, 0, False))

    def test_execute_memory_source_reads_64_bits(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0f700a1b"), rdx=0x2000,
                         xmm={1: 0xDEAD << 64})
            # only the 8 source bytes were read; seed them and re-run
            emu.memory.write(0x2000, 8, SRC)
            emu.memory.write(0x2008, 8, 0x9999999999999999)
            emu.step(decode(mod, bytes.fromhex("0f700a1b")))
            self.assertEqual(emu.xmm[1],
                             (0xDEAD << 64) | 0x1111222233334444)


if __name__ == "__main__":
    unittest.main()

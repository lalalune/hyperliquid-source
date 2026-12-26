import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115 as advance  # noqa: E402
import twap_finish_115 as finish  # noqa: E402

VA = 0x1000
MODULES = (advance, finish)
# mm2 words (low to high): 0x1111, 0x2222, 0x3333, 0x4444
SOURCE = 0x4444333322221111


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


def run(mod, code, rdx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[2] = rdx
    emu.xmm = [0xA5A5A5A5A5A5A5A5A5A5A5A5A5A5A5A5] * 16
    emu.xmm[2] = SOURCE | 0x9999999999999999 << 64
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 8, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class PshufwTests(unittest.TestCase):
    def test_decode_forms_and_prefixes(self):
        for mod in MODULES:
            # pshufw mm1, mm2, 0xe4 / pshufw mm3, [rdx], 0x1b
            row = decode(mod, bytes.fromhex("0f70cae4"))
            self.assertEqual((row.op, row.width, row.size, row.a, row.b,
                              row.target),
                             ("pshufw", 8, 4, ("x", 1), ("x", 2), 0xE4))
            row = decode(mod, bytes.fromhex("0f701a1b"))
            self.assertEqual((row.op, row.width, row.size, row.a, row.target),
                             ("pshufw", 8, 4, ("x", 3), 0x1B))
            self.assertEqual(row.b[0], "m")
            # F3 (PSHUFHW) and F3 mixed with 66/F2 stay undecodable
            for code in ("f30f70cae4", "66f30f70cae4", "f3660f70cae4",
                         "f2f30f70cae4"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # siblings still decode as before
            self.assertEqual(decode(mod, bytes.fromhex("660f70cae4")).op,
                             "pshufd")
            self.assertEqual(decode(mod, bytes.fromhex("f20f70cae4")).op,
                             "pshuflw")
            # REX.R/B do not extend MM registers
            row = decode(mod, bytes.fromhex("490f70cae4"))
            self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))

    def test_register_shuffle(self):
        for mod in MODULES:
            # imm 0xe4 = identity order 0,1,2,3
            emu, _ = run(mod, bytes.fromhex("0f70cae4"))
            self.assertEqual(emu.xmm[1] & (1 << 64) - 1, SOURCE)
            # imm 0x1b = reverse order 3,2,1,0
            emu, _ = run(mod, bytes.fromhex("0f70ca1b"))
            self.assertEqual(emu.xmm[1] & (1 << 64) - 1,
                             0x1111222233334444)
            # imm 0x00 broadcasts word 0; source high bits and the
            # destination upper half are untouched, flags untouched
            emu, _ = run(mod, bytes.fromhex("0f70ca00"))
            self.assertEqual(emu.xmm[1] & (1 << 64) - 1,
                             0x1111111111111111)
            self.assertEqual(emu.xmm[1] >> 64, 0xA5A5A5A5A5A5A5A5)
            self.assertEqual(emu.xmm[2], SOURCE | 0x9999999999999999 << 64)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of
                            and emu.pf)

    def test_memory_shuffle_reads_eight_bytes(self):
        for mod in MODULES:
            # pshufw mm3, [rdx], 0x1b reads only the m64 at [rdx]
            emu, _ = run(mod, bytes.fromhex("0f701a1b"), rdx=0x2001,
                         mem={0x2001: SOURCE, 0x2009: 0xFFFFFFFFFFFFFFFF})
            self.assertEqual(emu.xmm[3] & (1 << 64) - 1,
                             0x1111222233334444)
            self.assertEqual(emu.memory.read(0x2001, 8), SOURCE)


if __name__ == "__main__":
    unittest.main()

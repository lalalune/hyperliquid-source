import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import book_peer_clear_115 as book  # noqa: E402

VA = 0x1000
MODULES = (bole, book)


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


def run(mod, code, xmm2=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xDEADBEEF] * 16
    emu.xmm = [0xA5] * 16
    emu.xmm[2] = xmm2
    emu.memory = Memory()
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class MovmskpsTests(unittest.TestCase):
    def test_decode_and_sibling(self):
        for mod in MODULES:
            # movmskps eax, xmm2 (bare 0F 50); movmskpd eax, xmm2 (66 0F 50)
            row = decode(mod, bytes.fromhex("0f50c2"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movmskps", 4, 3))
            row = decode(mod, bytes.fromhex("660f50c2"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movmskpd", 4, 4))
            # memory source and F2/F3 forms are #UD
            for code in ("0f5002", "f20f50c2", "f30f50c2"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))

    def test_execute_sign_bits(self):
        for mod in MODULES:
            # lane signs (low to high) 1,0,1,1 -> mask 0b1101
            src = (0x80000000 | 0x00000001 << 32 | 0xFFFFFFFF << 64
                   | 0x80000000 << 96)
            emu, _ = run(mod, bytes.fromhex("0f50c2"), xmm2=src)
            self.assertEqual(emu.regs[0], 0b1101)
            self.assertEqual(emu.xmm[2], src)
            self.assertTrue(emu.cf and emu.zf and emu.sf and emu.of)
            # all-clear and all-set extremes
            emu, _ = run(mod, bytes.fromhex("0f50c2"), xmm2=0)
            self.assertEqual(emu.regs[0], 0)
            emu, _ = run(mod, bytes.fromhex("0f50c2"),
                         xmm2=(1 << 128) - 1)
            self.assertEqual(emu.regs[0], 0b1111)
            # sibling MOVMSKPD still extracts the two double signs
            emu, _ = run(mod, bytes.fromhex("660f50c2"),
                         xmm2=(1 << 63) | (1 << 127))
            self.assertEqual(emu.regs[0], 0b11)


if __name__ == "__main__":
    unittest.main()

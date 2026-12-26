import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115 as book  # noqa: E402
import bridge_eth_event_wire_115 as bridge  # noqa: E402

VA = 0x1000
MODULES = (bridge, book)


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


def run(mod, code, xmm1=0, xmm2=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[3] = 0x2000  # rbx
    emu.xmm = [0xA5] * 16
    emu.xmm[1] = xmm1
    emu.xmm[2] = xmm2
    emu.xmm[9] = xmm2
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class UnpcklpdTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("660f14ca"))
            self.assertEqual((row.op, row.width, row.size),
                             ("unpcklpd", 16, 4))
            self.assertEqual((row.a, row.b), (("x", 1), ("x", 2)))
            row = decode(mod, bytes.fromhex("660f1403"))
            self.assertEqual(row.op, "unpcklpd")
            row = decode(mod, bytes.fromhex("66410f14c9"))
            self.assertEqual((row.op, row.a, row.b),
                             ("unpcklpd", ("x", 1), ("x", 9)))
            # F2/F3-prefixed forms stay rejected; siblings still decode
            for code in ("f2660f14ca", "f3660f14ca"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            self.assertEqual(decode(mod, bytes.fromhex("660f15ca")).op,
                             "unpckhpd")
            self.assertEqual(decode(mod, bytes.fromhex("0f15ca")).op,
                             "unpckhps")

    def test_unpcklpd_interleaves_low_qwords(self):
        dst = 0x1111111111111111_2222222222222222
        src = 0x3333333333333333_4444444444444444
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f14ca"),
                         xmm1=dst, xmm2=src)
            self.assertEqual(
                emu.xmm[1],
                0x4444444444444444_2222222222222222)
            self.assertEqual(emu.xmm[2], src)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_unpcklpd_memory_and_self_source(self):
        dst = 0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB
        mem = 0xCCCCCCCCCCCCCCCC_DDDDDDDDDDDDDDDD
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660f140b"),
                         xmm1=dst, mem=mem)
            self.assertEqual(
                emu.xmm[1],
                0xDDDDDDDDDDDDDDDD_BBBBBBBBBBBBBBBB)
            self.assertEqual(emu.memory.read(0x2000, 16), mem)
            emu, _ = run(mod, bytes.fromhex("660f14c9"),
                         xmm1=dst, xmm2=dst)
            self.assertEqual(
                emu.xmm[1],
                0xBBBBBBBBBBBBBBBB_BBBBBBBBBBBBBBBB)


if __name__ == "__main__":
    unittest.main()

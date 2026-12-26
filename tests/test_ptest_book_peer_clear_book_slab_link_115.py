import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_clear_115 as peer  # noqa: E402
import book_slab_link_115 as slab  # noqa: E402

VA = 0x1000
MODULES = (peer, slab)
MASK128 = (1 << 128) - 1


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


def run(mod, code, xmm1=0, xmm2=0, rdx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[2] = rdx
    emu.xmm = [0] * 16
    emu.xmm[1] = xmm1
    emu.xmm[2] = xmm2
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class PtestTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            for code in ("660f3817ca", "660f38170a"):
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.width, row.size),
                                 ("ptest", 16, 5))
            # bare / F2 / F3 / mixed prefixes stay undecodable
            for code in ("0f3817ca", "f20f3817ca", "f30f3817ca",
                         "66f20f3817ca", "f2660f3817ca"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling sqrtpd still decodes
            self.assertEqual(decode(mod, bytes.fromhex("660f51ca")).op,
                             "sqrtpd")

    def test_flag_combinations(self):
        # (dest, src, zf, cf): ZF=(dest&src)==0, CF=(~dest&src)==0
        cases = (
            (0, 0, True, True),
            (MASK128, MASK128, False, True),
            (0, MASK128, True, False),
            (0xF0F0, 0x0FF0, False, False),
            (0xFF00, 0x00FF, True, False),
            (MASK128, 0, True, True),
        )
        for mod in MODULES:
            for dest, src, zf, cf in cases:
                emu, _ = run(mod, bytes.fromhex("660f3817ca"),
                             xmm1=dest, xmm2=src)
                self.assertEqual((emu.zf, emu.cf), (zf, cf))
                self.assertFalse(emu.of or emu.sf or emu.pf or emu.af)
                # operands unchanged
                self.assertEqual((emu.xmm[1], emu.xmm[2]), (dest, src))

    def test_memory_source(self):
        for mod in MODULES:
            # ptest xmm1, [rdx]
            emu, _ = run(mod, bytes.fromhex("660f38170a"),
                         xmm1=0xFF00, rdx=0x2000, mem={0x2000: 0x0F00})
            self.assertEqual((emu.zf, emu.cf), (False, True))
            self.assertEqual(emu.xmm[1], 0xFF00)


if __name__ == "__main__":
    unittest.main()

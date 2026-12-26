import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115 as bridge  # noqa: E402
import book_peer_links_115 as book  # noqa: E402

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


def run(mod, code, rdx=0, xmm1=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[2] = rdx
    emu.xmm = [0xA5] * 16
    emu.xmm[1] = xmm1
    emu.memory = Memory()
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class MovntdqTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # movntdq [rdx], xmm1
            row = decode(mod, bytes.fromhex("660fe70a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movntdq", 16, 4))
            # register form is #UD; bare (MOVNTQ) / F2 / F3 / mixed
            # prefixes stay undecodable
            for code in ("660fe7ca", "0fe70a", "f20fe70a", "f30fe70a",
                         "66f20fe70a", "f2660fe70a", "66f30fe70a"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling movdqa / movdqu stores still decode
            self.assertIn(decode(mod, bytes.fromhex("660f7f0a")).op,
                          ("movx", "movaps"))
            self.assertEqual(decode(mod, bytes.fromhex("f30f7f0a")).op,
                             "movx")

    def test_aligned_store(self):
        value = 0x0123456789ABCDEFFEDCBA9876543210
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("660fe70a"),
                         rdx=0x2000, xmm1=value)
            self.assertEqual(emu.memory.read(0x2000, 16), value)
            self.assertEqual(emu.memory.read(0x1FF0, 16), 0)
            self.assertEqual(emu.memory.read(0x2010, 16), 0)
            # source and other registers / flags untouched
            self.assertEqual(emu.xmm[1], value)
            self.assertEqual(emu.xmm[0], 0xA5)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_unaligned_store_faults_and_zero_store(self):
        for mod in MODULES:
            # MOVNTDQ requires 16-byte alignment (#GP otherwise)
            with self.assertRaises(mod.Halt):
                run(mod, bytes.fromhex("660fe70a"),
                    rdx=0x2003, xmm1=(1 << 128) - 1)
            emu, _ = run(mod, bytes.fromhex("660fe70a"),
                         rdx=0x2000, xmm1=0)
            self.assertEqual(emu.memory.read(0x2000, 16), 0)


if __name__ == "__main__":
    unittest.main()

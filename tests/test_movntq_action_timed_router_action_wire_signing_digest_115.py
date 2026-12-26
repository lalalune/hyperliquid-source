import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115 as router  # noqa: E402
import action_wire_signing_digest_115 as digest  # noqa: E402

VA = 0x1000
MODULES = (router, digest)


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


class MovntqTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # movntq [rdx], mm1
            row = decode(mod, bytes.fromhex("0fe70a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movntq", 8, 3))
            # register form is #UD; 66 (MOVNTDQ) / F2 / F3 / mixed
            # prefixes stay undecodable
            for code in ("0fe7ca", "660fe70a", "f20fe70a", "f30fe70a",
                         "66f20fe70a", "f2660fe70a", "66f30fe70a"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling movq / movdqa stores still decode
            self.assertEqual(decode(mod, bytes.fromhex("0f7f0a")).op,
                             "movx")
            self.assertEqual(decode(mod, bytes.fromhex("660f7f0a")).op,
                             "movx")

    def test_aligned_store_low64_only(self):
        value = 0x0123456789ABCDEFFEDCBA9876543210
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("0fe70a"),
                         rdx=0x2000, xmm1=value)
            # only the low 64 bits are stored
            self.assertEqual(emu.memory.read(0x2000, 8),
                             0xFEDCBA9876543210)
            self.assertEqual(emu.memory.read(0x1FF8, 8), 0)
            self.assertEqual(emu.memory.read(0x2008, 8), 0)
            # source and other registers / flags untouched
            self.assertEqual(emu.xmm[1], value)
            self.assertEqual(emu.xmm[0], 0xA5)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_unaligned_store_faults_and_zero_store(self):
        for mod in MODULES:
            # MOVNTQ requires 8-byte alignment (#GP otherwise)
            with self.assertRaises(mod.Halt):
                run(mod, bytes.fromhex("0fe70a"),
                    rdx=0x2003, xmm1=(1 << 128) - 1)
            emu, _ = run(mod, bytes.fromhex("0fe70a"),
                         rdx=0x2000, xmm1=0)
            self.assertEqual(emu.memory.read(0x2000, 8), 0)


if __name__ == "__main__":
    unittest.main()

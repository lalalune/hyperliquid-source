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


class MovntpsMovntpdTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # movntps [rdx], xmm1 / movntpd [rdx], xmm1
            row = decode(mod, bytes.fromhex("0f2b0a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movntps", 16, 3))
            row = decode(mod, bytes.fromhex("660f2b0a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("movntpd", 16, 4))
            # register form is #UD; F2 / F3 / mixed prefixes rejected
            for code in ("0f2bca", "660f2bca", "f20f2b0a", "f30f2b0a",
                         "66f20f2b0a", "f2660f2b0a", "66f30f2b0a"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling movaps store still decodes
            self.assertEqual(decode(mod, bytes.fromhex("0f290a")).op,
                             "movx")

    def test_aligned_store_full128(self):
        value = 0x0123456789ABCDEFFEDCBA9876543210
        for mod in MODULES:
            for code in ("0f2b0a", "660f2b0a"):
                emu, _ = run(mod, bytes.fromhex(code),
                             rdx=0x2000, xmm1=value)
                self.assertEqual(emu.memory.read(0x2000, 16), value)
                self.assertEqual(emu.memory.read(0x1FF0, 16), 0)
                self.assertEqual(emu.memory.read(0x2010, 16), 0)
                self.assertEqual(emu.xmm[1], value)
                self.assertEqual(emu.xmm[0], 0xA5)
                self.assertTrue(emu.cf and emu.zf and emu.sf
                                and emu.of and emu.pf and emu.af)

    def test_unaligned_faults_and_zero_store(self):
        for mod in MODULES:
            for code in ("0f2b0a", "660f2b0a"):
                with self.assertRaises(mod.Halt):
                    run(mod, bytes.fromhex(code), rdx=0x2008, xmm1=1)
            emu, _ = run(mod, bytes.fromhex("0f2b0a"), rdx=0x2000, xmm1=0)
            self.assertEqual(emu.memory.read(0x2000, 16), 0)


if __name__ == "__main__":
    unittest.main()

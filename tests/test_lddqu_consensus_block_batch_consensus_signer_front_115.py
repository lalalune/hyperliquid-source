import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115 as batch  # noqa: E402
import consensus_signer_front_115 as signer  # noqa: E402

VA = 0x1000
MODULES = (batch, signer)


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


def run(mod, code, rdx=0, mem=None):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[2] = rdx
    emu.xmm = [0xA5] * 16
    emu.memory = Memory()
    for va, val in (mem or {}).items():
        emu.memory.write(va, 16, val)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = emu.af = True
    emu.step(row)
    return emu, row


class LddquTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # lddqu xmm1, [rdx]
            row = decode(mod, bytes.fromhex("f20ff00a"))
            self.assertEqual((row.op, row.width, row.size),
                             ("lddqu", 16, 4))
            # register form is #UD; bare / 66 / F3 / mixed prefixes
            # stay undecodable
            for code in ("f20ff0ca", "0ff00a", "660ff00a", "f30ff00a",
                         "66f20ff00a", "f2660ff00a", "f3f20ff00a"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(code))
            # sibling movdqu / movdqa still decode
            self.assertEqual(decode(mod, bytes.fromhex("f30f6fca")).op,
                             "movx")
            self.assertEqual(decode(mod, bytes.fromhex("660f6fca")).op,
                             "movx")

    def test_unaligned_load(self):
        value = 0x0123456789ABCDEFFEDCBA9876543210
        for mod in MODULES:
            # unaligned source address: the whole point of LDDQU
            emu, _ = run(mod, bytes.fromhex("f20ff00a"),
                         rdx=0x2003, mem={0x2003: value})
            self.assertEqual(emu.xmm[1], value)
            # other registers and flags untouched
            self.assertEqual(emu.xmm[0], 0xA5)
            self.assertEqual(emu.xmm[2], 0xA5)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf and emu.af)

    def test_aligned_and_zero_load(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("f20ff00a"),
                         rdx=0x2000, mem={0x2000: (1 << 128) - 1})
            self.assertEqual(emu.xmm[1], (1 << 128) - 1)
            emu, _ = run(mod, bytes.fromhex("f20ff00a"), rdx=0x2000)
            self.assertEqual(emu.xmm[1], 0)


if __name__ == "__main__":
    unittest.main()

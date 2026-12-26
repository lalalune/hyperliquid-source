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


def run(mod, code, rcx=0, rbx=0, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0xAAAAAAAAAAAAAAAA] * 16
    emu.regs[1] = rcx  # rcx, the inverted VEX.vvvv register
    emu.regs[3] = rbx  # rbx, register source / memory base
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class AndnTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # andn %rbx,%rcx,%rax (gcc): dest=rax, src=rbx, inv=rcx.
            row = decode(mod, bytes.fromhex("c4e2f0f2c3"))
            self.assertEqual((row.op, row.width, row.size), ("andn", 8, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 0), ("r", 3), 1))
            # andn %ebx,%ecx,%eax (gcc): 32-bit form.
            row = decode(mod, bytes.fromhex("c4e270f2c3"))
            self.assertEqual((row.op, row.width, row.size), ("andn", 4, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 0), ("r", 3), 1))
            # Memory source: andn (%rbx),%rcx,%rax.
            row = decode(mod, bytes.fromhex("c4e2f0f203"))
            self.assertEqual(row.b[0], "m")
            # Wrong pp, L=1, wrong map, and non-F2 stay undecodable.
            for bad in ("c4e2f2f2c3", "c4e2f4f2c3", "c4e3f0f2c3",
                        "c4e2f0f5c3"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(bad))
            # Sibling AND still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("4821d8")).op, "and")

    def test_execute_64_and_flags(self):
        for mod in MODULES:
            # ~0xFF00 & all-ones keeps everything but bits 8-15.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f2c3"),
                         rcx=0xFF00, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xFFFFFFFFFFFF00FF)
            self.assertFalse(emu.cf or emu.of or emu.zf)
            self.assertTrue(emu.sf)
            self.assertTrue(emu.pf)  # undefined, left alone
            self.assertEqual(emu.regs[3], 0xFFFFFFFFFFFFFFFF)
            # Inverted all-ones yields 0 with ZF set, CF/OF/SF clear.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f2c3"),
                         rcx=0xFFFFFFFFFFFFFFFF, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0)
            self.assertTrue(emu.zf)
            self.assertFalse(emu.cf or emu.of or emu.sf)
            # Inverted zero passes the source through unchanged.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f2c3"),
                         rcx=0, rbx=0x123456789ABCDEF0)
            self.assertEqual(emu.regs[0], 0x123456789ABCDEF0)
            self.assertFalse(emu.cf or emu.of or emu.zf or emu.sf)

    def test_execute_32_and_memory(self):
        for mod in MODULES:
            # 32-bit form zero-extends; high inverted bits ignored.
            emu, _ = run(mod, bytes.fromhex("c4e270f2c3"),
                         rcx=0xFFFFFFFF0000FFFF, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xFFFF0000)
            self.assertTrue(emu.sf)
            self.assertFalse(emu.cf or emu.of or emu.zf)
            emu, _ = run(mod, bytes.fromhex("c4e270f2c3"),
                         rcx=0x80000000, rbx=0xFFFFFFFF)
            self.assertEqual(emu.regs[0], 0x7FFFFFFF)
            self.assertFalse(emu.cf or emu.of or emu.zf or emu.sf)
            # Memory source at rbx=0x2000.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f203"),
                         rcx=0x0F0F0F0F0F0F0F0F, rbx=0x2000,
                         mem=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xF0F0F0F0F0F0F0F0)
            self.assertTrue(emu.sf)
            self.assertFalse(emu.cf or emu.of or emu.zf)


if __name__ == "__main__":
    unittest.main()

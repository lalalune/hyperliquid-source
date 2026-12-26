import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import consensus_block_batch_115 as batch  # noqa: E402

VA = 0x1000
MODULES = (bole, batch)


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
    emu.regs[1] = rcx  # rcx, the VEX.vvvv index register
    emu.regs[3] = rbx  # rbx, register source / memory base
    emu.memory = Memory()
    emu.memory.write(0x2000, 16, mem)
    emu.cf = emu.of = emu.zf = emu.sf = emu.pf = True
    emu.step(row)
    return emu, row


class BzhiTests(unittest.TestCase):
    def test_decode_forms_and_invalid_rejected(self):
        for mod in MODULES:
            # bzhi %rcx,%rbx,%rax (gcc): dest=rax, src=rbx, index=rcx.
            row = decode(mod, bytes.fromhex("c4e2f0f5c3"))
            self.assertEqual((row.op, row.width, row.size), ("bzhi", 8, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 0), ("r", 3), 1))
            # bzhi %ecx,%ebx,%eax (gcc): 32-bit form.
            row = decode(mod, bytes.fromhex("c4e270f5c3"))
            self.assertEqual((row.op, row.width, row.size), ("bzhi", 4, 5))
            self.assertEqual((row.a, row.b, row.target),
                             (("r", 0), ("r", 3), 1))
            # Memory source: bzhi %rcx,(%rbx),%rax.
            row = decode(mod, bytes.fromhex("c4e2f0f503"))
            self.assertEqual(row.b[0], "m")
            # Wrong pp, L=1, wrong map, and non-F5 stay undecodable.
            for bad in ("c4e2f2f5c3", "c4e2f4f5c3", "c4e3f0f5c3",
                        "c4e2f0f7c3"):
                with self.assertRaises(mod.EvidenceError):
                    decode(mod, bytes.fromhex(bad))
            # Sibling SHR still decodes.
            self.assertEqual(decode(mod, bytes.fromhex("48d3e8")).op, "shr")

    def test_execute_64_and_flags(self):
        for mod in MODULES:
            # Index 12 keeps low 12 bits; CF/OF clear, ZF/SF clear.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f5c3"),
                         rcx=12, rbx=0x123456789ABCDEF0)
            self.assertEqual(emu.regs[0], 0xEF0)
            self.assertFalse(emu.cf or emu.of or emu.zf or emu.sf)
            self.assertTrue(emu.pf)  # undefined, left alone
            self.assertEqual(emu.regs[3], 0x123456789ABCDEF0)
            # Index 0 yields 0 with ZF set, CF clear.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f5c3"),
                         rcx=0, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0)
            self.assertTrue(emu.zf)
            self.assertFalse(emu.cf or emu.of or emu.sf)
            # Index past the operand keeps the source, CF set, SF set.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f5c3"),
                         rcx=64, rbx=0x8000000000000001)
            self.assertEqual(emu.regs[0], 0x8000000000000001)
            self.assertTrue(emu.cf and emu.sf)
            self.assertFalse(emu.of or emu.zf)
            # Only the index low byte counts.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f5c3"),
                         rcx=0x108, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xFF)
            self.assertFalse(emu.cf)

    def test_execute_32_and_memory(self):
        for mod in MODULES:
            # 32-bit form zero-extends; index 32 sets CF, keeps source.
            emu, _ = run(mod, bytes.fromhex("c4e270f5c3"),
                         rcx=32, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xFFFFFFFF)
            self.assertTrue(emu.cf and emu.sf)
            self.assertFalse(emu.of or emu.zf)
            emu, _ = run(mod, bytes.fromhex("c4e270f5c3"),
                         rcx=8, rbx=0xFFFFFFFFFFFFFFFF)
            self.assertEqual(emu.regs[0], 0xFF)
            self.assertFalse(emu.cf or emu.sf)
            # Memory source at rbx=0x2000, index 16.
            emu, _ = run(mod, bytes.fromhex("c4e2f0f503"),
                         rcx=16, rbx=0x2000, mem=0x123456789ABCDEF0)
            self.assertEqual(emu.regs[0], 0xDEF0)
            self.assertFalse(emu.cf or emu.of or emu.zf or emu.sf)


if __name__ == "__main__":
    unittest.main()

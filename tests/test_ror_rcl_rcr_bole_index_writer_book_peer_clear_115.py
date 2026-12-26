import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_index_writer_115 as bole  # noqa: E402
import book_peer_clear_115 as book  # noqa: E402

VA = 0x1000
MODULES = (bole, book)
RAX, RCX, RBX = 0, 1, 3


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


def run(mod, code, rax=0, rcx=0, cf=False, mem=0):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[RAX] = rax
    emu.regs[RCX] = rcx
    emu.regs[RBX] = 0x2000  # memory base
    emu.memory = Memory()
    emu.memory.write(0x2000, 8, mem)
    emu.cf = cf
    emu.of = False
    emu.zf = emu.sf = emu.pf = True  # rotates must not touch these
    emu.step(row)
    return emu, row


class RorRclRcrTests(unittest.TestCase):
    def test_decode_forms(self):
        # Encodings confirmed with gcc/objdump.
        forms = (("d1c8", "ror", 4), ("d1d0", "rcl", 4),
                 ("d1d8", "rcr", 4), ("d3c8", "ror", 4),
                 ("c1d003", "rcl", 4), ("c0d802", "rcr", 1),
                 ("48d1d0", "rcl", 8), ("66d1c8", "ror", 2),
                 ("48d3d3", "rcl", 8), ("d2d0", "rcl", 1))
        for mod in MODULES:
            for code, op, width in forms:
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.width), (op, width))
            row = decode(mod, bytes.fromhex("66d11b"))  # rcrw $1,(%rbx)
            self.assertEqual((row.op, row.width, row.a[0]), ("rcr", 2, "m"))
            # Sibling ROL/SHL (shift group /0 and /4) still decode.
            self.assertEqual(decode(mod, bytes.fromhex("d1c0")).op, "rol")
            self.assertEqual(decode(mod, bytes.fromhex("d1e0")).op, "shl")

    def test_execute_count_one_and_flags(self):
        for mod in MODULES:
            # ror $1,%eax: 1 -> 0x80000000, CF=MSB, OF=MSB xor next bit.
            emu, _ = run(mod, bytes.fromhex("d1c8"), rax=1)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (0x80000000, True, True))
            emu, _ = run(mod, bytes.fromhex("d1c8"), rax=0xC0000000)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (0x60000000, False, True))
            # rcl $1,%eax through CF both ways; OF=MSB xor CF.
            emu, _ = run(mod, bytes.fromhex("d1d0"), rax=0x80000000, cf=True)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (1, True, True))
            emu, _ = run(mod, bytes.fromhex("d1d0"), rax=0x40000000)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (0x80000000, False, True))
            # rcr $1,%eax through CF both ways; OF=MSB xor next bit.
            emu, _ = run(mod, bytes.fromhex("d1d8"), rax=1, cf=True)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (0x80000000, True, True))
            emu, _ = run(mod, bytes.fromhex("d1d8"), rax=3)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (1, True, False))
            self.assertTrue(emu.sf and emu.zf and emu.pf)

    def test_execute_count_masking_and_wraparound(self):
        for mod in MODULES:
            # Byte RCL/RCR by 9 is the identity, CF included (mod 9).
            emu, _ = run(mod, bytes.fromhex("c0d009"), rax=0x80, cf=True)
            self.assertEqual((emu.regs[RAX] & 0xFF, emu.cf), (0x80, True))
            emu, _ = run(mod, bytes.fromhex("c0d809"), rax=0x01)
            self.assertEqual((emu.regs[RAX] & 0xFF, emu.cf), (0x01, False))
            # Byte ROR by 8 restores the value but CF takes the MSB.
            emu, _ = run(mod, bytes.fromhex("c0c808"), rax=0x80)
            self.assertEqual((emu.regs[RAX] & 0xFF, emu.cf), (0x80, True))
            # Masked count 0 (imm8 0, and CL=32 at 32-bit width) is a
            # no-op: operand and every flag untouched.
            emu, _ = run(mod, bytes.fromhex("c1d000"), rax=0x12345678,
                         cf=True)
            self.assertEqual((emu.regs[RAX], emu.cf, emu.of),
                             (0x12345678, True, False))
            emu, _ = run(mod, bytes.fromhex("d3d0"), rax=0x12345678,
                         rcx=32, cf=True)
            self.assertEqual((emu.regs[RAX], emu.cf), (0x12345678, True))
            # CL=33 masks to 1 at 32-bit width; CL=65 masks to 1 at
            # 64-bit width, CL=64 masks to 0 there.
            emu, _ = run(mod, bytes.fromhex("d3c8"), rax=1, rcx=33)
            self.assertEqual((emu.regs[RAX], emu.cf), (0x80000000, True))
            emu, _ = run(mod, bytes.fromhex("48d3d0"),
                         rax=0x8000000000000000, rcx=65, cf=True)
            self.assertEqual((emu.regs[RAX], emu.cf), (1, True))
            emu, _ = run(mod, bytes.fromhex("48d3d0"),
                         rax=0x8000000000000000, rcx=64, cf=True)
            self.assertEqual((emu.regs[RAX], emu.cf),
                             (0x8000000000000000, True))
            # Memory destination: rcrw $1,(%rbx) through CF.
            emu, _ = run(mod, bytes.fromhex("66d11b"), mem=0x0001, cf=True)
            self.assertEqual((emu.memory.read(0x2000, 2), emu.cf),
                             (0x8000, True))
            self.assertTrue(emu.sf and emu.zf and emu.pf)


if __name__ == "__main__":
    unittest.main()

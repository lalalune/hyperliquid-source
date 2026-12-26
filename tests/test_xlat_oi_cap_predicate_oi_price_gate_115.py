import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115 as cap  # noqa: E402
import oi_price_gate_115 as price  # noqa: E402

VA = 0x1000
MODULES = (cap, price)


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


def run(mod, code, rax, rbx, table):
    row = decode(mod, code)
    emu = mod.Machine.__new__(mod.Machine)
    emu.regs = [0] * 16
    emu.regs[mod.RAX] = rax
    emu.regs[mod.RBX] = rbx
    emu.memory = Memory()
    for offset, value in table.items():
        emu.memory.write((rbx + offset) & 0xFFFFFFFFFFFFFFFF, 1, value)
    emu.cf = emu.zf = emu.sf = emu.of = emu.pf = True
    emu.step(row)
    return emu, row


class XlatTests(unittest.TestCase):
    def test_decode_xlat_and_siblings(self):
        for mod in MODULES:
            row = decode(mod, bytes.fromhex("d7"))
            self.assertEqual((row.op, row.width, row.size), ("xlat", 1, 1))
            # 66/F2/F3/REX are ignored prefixes for XLAT.
            for code, size in (("66d7", 2), ("f2d7", 2), ("f3d7", 2),
                               ("48d7", 2)):
                row = decode(mod, bytes.fromhex(code))
                self.assertEqual((row.op, row.size), ("xlat", size))
            self.assertEqual(decode(mod, bytes.fromhex("9f")).op, "lahf")
            self.assertEqual(decode(mod, bytes.fromhex("9e")).op, "sahf")

    def test_xlat_translates_al_through_rbx_table(self):
        for mod in MODULES:
            emu, _ = run(mod, bytes.fromhex("d7"),
                         rax=0x1122334455667783, rbx=0x2000,
                         table={0x83: 0x5A, 0x00: 0x11})
            self.assertEqual(emu.regs[mod.RAX], 0x112233445566775A)
            self.assertEqual(emu.regs[mod.RBX], 0x2000)
            self.assertTrue(emu.cf and emu.zf and emu.sf
                            and emu.of and emu.pf)

    def test_xlat_al_is_unsigned_index_and_wraps(self):
        for mod in MODULES:
            # AL=0xFF indexes 255 bytes past RBX, not one byte before it.
            emu, _ = run(mod, bytes.fromhex("d7"),
                         rax=0xFF, rbx=0x2000,
                         table={0xFF: 0xA5, -1 & 0xFFFFFFFFFFFFFFFF: 0x00})
            self.assertEqual(emu.regs[mod.RAX], 0xA5)
            # The effective address wraps modulo 2**64.
            emu, _ = run(mod, bytes.fromhex("d7"),
                         rax=0x10, rbx=0xFFFFFFFFFFFFFFF8,
                         table={})
            emu2, _ = run(mod, bytes.fromhex("d7"),
                          rax=0x10, rbx=0xFFFFFFFFFFFFFFF8,
                          table={0x10: 0x3C})
            self.assertEqual(emu.regs[mod.RAX], 0)
            self.assertEqual(emu2.regs[mod.RAX], 0x3C)


if __name__ == "__main__":
    unittest.main()

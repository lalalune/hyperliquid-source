import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_router_115  # noqa: E402
import book_slab_link_115  # noqa: E402

VA = 0x1000
TABLE = 0x4000


class XlatTests(unittest.TestCase):
    def test_book_slab_decodes_and_executes_xlat(self):
        # D7 = XLAT (objdump: d7 = xlat %ds:(%rbx)); AL indexes the
        # table at RBX, only AL changes, flags are untouched.
        row = book_slab_link_115.decode(
            lambda va, n: b"\xd7".ljust(16, b"\x90"), VA)
        self.assertEqual((row.op, row.size, row.width), ("xlat", 1, 1))
        machine = book_slab_link_115.Machine.__new__(
            book_slab_link_115.Machine)
        machine.regs = [0] * 16
        machine.regs[book_slab_link_115.RAX] = 0x1122334455667702
        machine.regs[book_slab_link_115.RBX] = TABLE
        machine.cf = machine.zf = machine.sf = True
        machine.of = machine.pf = False
        machine.memory = types.SimpleNamespace(
            read=lambda addr, n: 0xAB if addr == TABLE + 2 else 0)
        self.assertEqual(machine.step(row), VA + 1)
        self.assertEqual(machine.regs[book_slab_link_115.RAX],
                         0x11223344556677AB)
        self.assertTrue(machine.cf and machine.zf and machine.sf)
        self.assertFalse(machine.of or machine.pf)

    def test_action_router_executes_xlat(self):
        emu = action_router_115.Emu.__new__(action_router_115.Emu)
        emu.rip = VA
        emu.r = [0] * 16
        emu.r[0] = 0xAABBCCDDEEFF0003
        emu.r[3] = TABLE
        emu.mem = {TABLE + 3: 0x5A}
        emu.visited = set()
        emu.cf = emu.zf = emu.pf = emu.sf = emu.of = True
        emu.img = types.SimpleNamespace(
            byte=lambda p: 0xD7, read=lambda p, n: b"\xd7" * n)
        emu.step()
        self.assertEqual(emu.rip, VA + 1)
        self.assertEqual(emu.r[0], 0xAABBCCDDEEFF005A)
        self.assertTrue(emu.cf and emu.zf and emu.pf and emu.sf and emu.of)


if __name__ == "__main__":
    unittest.main()

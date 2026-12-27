"""Regression: SHLD/SHRD count is masked to 5 bits even at 64-bit width.

Intel SDM SHLD/SHRD: the count is masked to 5 bits (0..31) regardless of
operand size, unlike SHL/SHR which mask to 6 bits in 64-bit mode.  A count
of 32 is therefore a no-op that preserves the destination and the flags,
and a count of 33 shifts by 1.
"""
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda *a: []))
sys.modules.setdefault("fde_extents", types.SimpleNamespace(eh_frame_records=lambda *a: []))
import node115_blst_modarith_exec as t  # noqa: E402

RAX, RBX = 0x1122334455667788, 0x8000000000000000


def run(raw, rcx=0):
    cpu = t.Cpu.__new__(t.Cpu)
    cpu.image = None
    cpu.patches = {i: b for i, b in enumerate(raw)}
    cpu.cache = {}
    cpu.reset()
    cpu.regs[0] = RAX
    cpu.regs[1] = rcx
    cpu.regs[3] = RBX
    cpu.cf = cpu.zf = cpu.sf = cpu.of = 1
    cpu.pf = 1
    cpu.step()
    return cpu


class ShldShrdCountMask(unittest.TestCase):
    def test_shld_imm32_is_noop(self):
        cpu = run(bytes([0x48, 0x0F, 0xA4, 0xD8, 32]))  # shld rax, rbx, 32
        self.assertEqual(cpu.regs[0], RAX)
        self.assertTrue(cpu.cf and cpu.zf and cpu.sf and cpu.of and cpu.pf)

    def test_shrd_imm33_shifts_by_one(self):
        cpu = run(bytes([0x48, 0x0F, 0xAC, 0xD8, 33]))  # shrd rax, rbx, 33
        self.assertEqual(cpu.regs[0], RAX >> 1)
        self.assertFalse(cpu.cf)
        self.assertFalse(cpu.sf)
        self.assertFalse(cpu.zf)

    def test_shld_cl32_is_noop(self):
        cpu = run(bytes([0x48, 0x0F, 0xA5, 0xD8]), rcx=32)  # shld rax, rbx, cl
        self.assertEqual(cpu.regs[0], RAX)
        self.assertTrue(cpu.cf and cpu.zf and cpu.sf and cpu.of and cpu.pf)


if __name__ == "__main__":
    unittest.main()

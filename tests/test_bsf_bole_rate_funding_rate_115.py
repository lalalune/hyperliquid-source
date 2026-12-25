import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_rate115  # noqa: E402
import bole_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115)


def run(tool, code, rax=0, rbx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(row)
    return machine


class BsfTests(unittest.TestCase):
    def test_bsf_finds_lowest_set_bit(self):
        # 0F BC C3: bsf eax, ebx.
        for tool in TOOLS:
            for source, expected in ((0x8000, 15), (0x40, 6), (0x03, 0)):
                with self.subTest(tool=tool.__name__, source=source):
                    machine = run(tool, "0fbcc3", rbx=source)
                    self.assertEqual(machine.regs[tool.RAX], expected)
                    self.assertFalse(machine.zf)

    def test_bsf_zero_source_sets_zf_and_keeps_destination(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fbcc3", rax=0x1234, rbx=0)
                self.assertEqual(machine.regs[tool.RAX], 0x1234)
                self.assertTrue(machine.zf)

    def test_bsf_qword_source(self):
        # 48 0F BC C3: bsf rax, rbx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "480fbcc3", rbx=1 << 63)
                self.assertEqual(machine.regs[tool.RAX], 63)
                self.assertFalse(machine.zf)

    def test_bsf_word_operand_ignores_upper_bits(self):
        # 66 0F BC C3: bsf ax, bx reads only the low word of the source.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "660fbcc3", rax=0x1234, rbx=0x10000)
                self.assertEqual(machine.regs[tool.RAX], 0x1234)
                self.assertTrue(machine.zf)
                machine = run(tool, "660fbcc3", rbx=0x0100)
                self.assertEqual(machine.regs[tool.RAX] & 0xFFFF, 8)
                self.assertFalse(machine.zf)

    def test_bsf_memory_source(self):
        # 0F BC 03: bsf eax, [rbx].
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = tool.HEAP_BASE
                machine.memory.write(tool.HEAP_BASE, 4, 0x40)
                blob = bytes.fromhex("0fbc03").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertEqual(machine.regs[tool.RAX], 6)
                self.assertFalse(machine.zf)

    def test_movzx_sibling_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "0fb6c3", rbx=0x80)
                self.assertEqual(machine.regs[tool.RAX], 0x80)

    def test_tzcnt_sibling_unchanged(self):
        # F3 0F BC C3: tzcnt eax, ebx still decodes as TZCNT, not BSF.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "f30fbcc3", rbx=0x40)
                self.assertEqual(machine.regs[tool.RAX], 6)
                machine = run(tool, "f30fbcc3", rbx=0)
                self.assertEqual(machine.regs[tool.RAX], 32)


if __name__ == "__main__":
    unittest.main()

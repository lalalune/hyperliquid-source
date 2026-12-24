import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115  # noqa: E402
import funding_rate115  # noqa: E402

TOOLS = (bole_rate115, funding_rate115)
CMOVE = 4


def run(tool, width, rax, rbx, zf):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.zf = zf
    machine.step(tool.Insn(0, 3, "cmov", ("r", tool.RAX), ("r", tool.RBX),
                           width=width, cc=CMOVE))
    return machine


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class CmovTests(unittest.TestCase):
    def test_decode_cmove(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x0F, 0x44, 0xC3]), 0)
                self.assertEqual((row.op, row.width, row.cc), ("cmov", 4, CMOVE))

    def test_not_taken_dword_cmov_leaves_full_destination(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 4, 0xDEADBEEF12345678, 0x9ABCDEF0, False)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12345678)

    def test_taken_dword_cmov_zero_extends(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 4, 0xDEADBEEF12345678, 0x9ABCDEF0, True)
                self.assertEqual(machine.regs[tool.RAX], 0x9ABCDEF0)

    def test_qword_and_word_cmov_controls(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 8, 0x1111111111111111,
                              0x2222222222222222, False)
                self.assertEqual(machine.regs[tool.RAX], 0x1111111111111111)
                machine = run(tool, 8, 0x1111111111111111,
                              0x2222222222222222, True)
                self.assertEqual(machine.regs[tool.RAX], 0x2222222222222222)
                machine = run(tool, 2, 0xDEADBEEF12345678, 0x9ABCDEF0, True)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF1234DEF0)
                machine = run(tool, 2, 0xDEADBEEF12345678, 0x9ABCDEF0, False)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12345678)


if __name__ == "__main__":
    unittest.main()

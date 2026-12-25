import importlib.util
import os
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "node115_lu_opt_groups47_51_53_54_55_leaves", os.path.join(ROOT, "tools", "node115_lu_opt_groups47_51_53_54_55_leaves.py"))
TOOL = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(TOOL)

HEADER = "artifacts/node/115/hl-node:     file format elf64-x86-64\n"
BANNER = "Disassembly of section .text:\n"
LABEL = "0000000006372250 <leaf>:\n"
INSN = " 6372250:\t55                   \tpush   %rbp\n"
CONT2 = " 637225f:\t00 00 \n"
CONT3 = " 6372261:\t00 00 00 \n"


class StrictLinesTest(unittest.TestCase):
    def count(self, text):
        with tempfile.NamedTemporaryFile(
                "w", suffix=".txt", delete=False) as f:
            f.write(text)
            path = f.name
        try:
            return TOOL.strict_lines(path)
        finally:
            os.unlink(path)

    def test_counts_instruction_lines(self):
        self.assertEqual(self.count(INSN), 1)
        self.assertEqual(self.count(INSN + INSN), 2)

    def test_allows_legitimate_non_instruction_lines(self):
        self.assertEqual(self.count(""), 0)
        self.assertEqual(self.count("\n"), 0)
        self.assertEqual(self.count(HEADER), 0)
        self.assertEqual(self.count(BANNER), 0)
        self.assertEqual(self.count(LABEL), 0)
        self.assertEqual(self.count(CONT2), 0)
        self.assertEqual(self.count(CONT3), 0)
        self.assertEqual(
            self.count(HEADER + "\n" + BANNER + "\n" + LABEL + INSN
                       + CONT2 + INSN.rstrip("\n")), 2)

    def test_refuses_malformed_lines(self):
        for bad in ("garbage\n", "   \n", " 6372250:\t55\n",
                    " 6372250: 55 \tpush   %rbp\n",
                    " 637225G:\t55                   \tpush   %rbp\n",
                    "6372250 <leaf>\n", "Disassembly of section .data\n",
                    "hl-node:     file format elf32-i386\n",
                    " 637225f:\t0g 00 \n", " 637225f:\t00 0 \n"):
            with self.assertRaises(ValueError, msg=bad):
                self.count(INSN + bad)

    def test_error_names_line_number(self):
        with self.assertRaises(ValueError) as caught:
            self.count(HEADER + INSN + "garbage\n")
        self.assertIn(":3:", str(caught.exception))


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115  # noqa: E402
import node_runtime_clap_arg_display_115  # noqa: E402

TOOLS = (book_slab_link_115, node_runtime_clap_arg_display_115)


def run(tool, op, width, dest, src, count, use_cl=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = dest
    machine.regs[tool.RDX] = src
    machine.regs[tool.RCX] = count if use_cl else 0
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), ("r", tool.RDX),
                           width=width, target=None if use_cl else count))
    return machine


class ShldShrdTests(unittest.TestCase):
    def check(self, op, width, dest, src, count, result, cf, zf, sf, pf, of=None, use_cl=False):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, op=op, width=width, count=count):
                m = run(tool, op, width, dest, src, count, use_cl)
                self.assertEqual(m.regs[tool.RBX], result)
                self.assertEqual((m.cf, m.zf, m.sf, m.pf), (cf, zf, sf, pf))
                if of is not None:
                    self.assertEqual(m.of, of)

    def test_shld_count_one(self):
        self.check("shld", 4, 0x80000000, 0, 1, 0, True, True, False, True, True)
        self.check("shld", 8, 0x8000000000000000, 0x8000000000000000, 1, 1,
                   True, False, False, False, True)
        self.check("shld", 2, 0x1234, 0xABCD, 4, 0x234A, True, False, False, False)

    def test_shrd_count_one_and_cl(self):
        self.check("shrd", 4, 1, 0, 1, 0, True, True, False, True, False)
        self.check("shrd", 4, 0, 1, 1, 0x80000000, False, False, True, True, True)
        self.check("shrd", 2, 0x1234, 0xABCD, 4, 0xD123, False, False, True, False)
        self.check("shrd", 4, 1, 0, 1, 0, True, True, False, True, False, use_cl=True)

    def test_word_count_masked_to_five_bits(self):
        # 66-prefixed shld: mask is 31, not bits - 1 = 15, so 17 stays 17.
        self.check("shld", 2, 0xFFFF, 0x8000, 17, 0, True, True, False, True)

    def test_zero_count_preserves_dest_and_flags(self):
        for count in (0, 32):
            for tool in TOOLS:
                with self.subTest(tool=tool.__name__, count=count):
                    m = run(tool, "shld", 4, 0x12345678, 0x9ABCDEF0, count)
                    self.assertEqual(m.regs[tool.RBX], 0x12345678)
                    self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_count_zero_clears_the_upper_half_of_a_dword_register(self):
        # The CPU writes the 32-bit destination even when the count is 0.
        for tool in TOOLS:
            for op in ("shld", "shrd"):
                with self.subTest(tool=tool.__name__, op=op):
                    machine = run(tool, op, 4, 0xDEADBEEF12345678, 0, 0)
                    self.assertEqual(machine.regs[tool.RBX], 0x12345678)
                    machine = run(tool, op, 2, 0xDEADBEEF12345678, 0, 0)
                    self.assertEqual(machine.regs[tool.RBX], 0xDEADBEEF12345678)


if __name__ == "__main__":
    unittest.main()

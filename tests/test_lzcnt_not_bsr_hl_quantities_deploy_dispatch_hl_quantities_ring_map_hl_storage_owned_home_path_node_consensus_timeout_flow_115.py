import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_deploy_dispatch_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402
import hl_storage_owned_home_path_115  # noqa: E402
import node115_consensus_timeout_flow  # noqa: E402

TOOLS = (hl_quantities_deploy_dispatch_115, hl_quantities_ring_map_115, hl_storage_owned_home_path_115, node115_consensus_timeout_flow,)


def run(tool, op, width, rax, rbx):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(tool.Insn(0, 5, op, ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class LzcntTests(unittest.TestCase):
    def test_decode_lzcnt_is_not_bsr(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0xF3, 0x48, 0x0F, 0xBD, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("lzcnt", 8))
                row = tool.decode(window([0x48, 0x0F, 0xBD, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("bsr", 8))

    def test_lzcnt_counts_leading_zeros(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "lzcnt", 8, 0, 1)
                self.assertEqual(machine.regs[tool.RAX], 63)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.zf)
                machine = run(tool, "lzcnt", 8, 0, 1 << 63)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertFalse(machine.cf)
                self.assertTrue(machine.zf)

    def test_lzcnt_of_zero_is_operand_size_with_cf_set(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "lzcnt", 8, 0xDEADBEEF, 0)
                self.assertEqual(machine.regs[tool.RAX], 64)
                self.assertTrue(machine.cf)
                self.assertFalse(machine.zf)

    def test_lzcnt_widths_and_bsr_control(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "lzcnt", 4, 0xDEADBEEF12345678,
                               0xFFFFFFFF0000FFFF)
                self.assertEqual(machine.regs[tool.RAX], 16)
                machine = run(tool, "lzcnt", 2, 0xDEADBEEF12345678,
                               0xFFFFFFFFFFFF00FF)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12340008)
                machine = run(tool, "bsr", 8, 0, 0x10)
                self.assertEqual(machine.regs[tool.RAX], 4)


if __name__ == "__main__":
    unittest.main()

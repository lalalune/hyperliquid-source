import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402
import fees_credit_caller_115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402

TOOLS = (evm_blake2f_compress115, evm_keccak_ripemd_115, fees_credit_caller_115, hl_quantities_deploy_dispatch_115,)


def run(tool, op, width, rax, rbx):
    machine = tool.Machine(types.SimpleNamespace(relative=dict))
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(tool.Insn(0, 5, op, ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


class PopcntTests(unittest.TestCase):
    def test_decode_f3_0f_b8_is_popcnt(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0xF3, 0x48, 0x0F, 0xB8, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("popcnt", 8))
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0x48, 0x0F, 0xB8, 0xC3]), 0)
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF2, 0x48, 0x0F, 0xB8, 0xC3]), 0)

    def test_popcnt_counts_set_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "popcnt", 8, 0, 0xF0)
                self.assertEqual(machine.regs[tool.RAX], 4)
                self.assertFalse(machine.zf)
                self.assertFalse(machine.cf)
                machine = run(tool, "popcnt", 8, 0, (1 << 64) - 1)
                self.assertEqual(machine.regs[tool.RAX], 64)

    def test_popcnt_of_zero_sets_zf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "popcnt", 8, 0xDEADBEEF, 0)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.zf)

    def test_popcnt_widths_and_bsf_control(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "popcnt", 4, 0xDEADBEEF12345678,
                               0xFFFFFFFF0000FFFF)
                self.assertEqual(machine.regs[tool.RAX], 16)
                machine = run(tool, "popcnt", 2, 0xDEADBEEF12345678,
                               0xFFFFFFFFFFFF00FF)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12340008)
                machine = run(tool, "bsf", 8, 0, 0x10)
                self.assertEqual(machine.regs[tool.RAX], 4)


if __name__ == "__main__":
    unittest.main()

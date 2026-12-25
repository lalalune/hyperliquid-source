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


class BsfTests(unittest.TestCase):
    def test_decode_plain_0f_bc_is_bsf_not_undecodable(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                row = tool.decode(window([0x48, 0x0F, 0xBC, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("bsf", 8))
                row = tool.decode(window([0xF3, 0x48, 0x0F, 0xBC, 0xC3]), 0)
                self.assertEqual((row.op, row.width), ("tzcnt", 8))
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF2, 0x48, 0x0F, 0xBC, 0xC3]), 0)

    def test_bsf_finds_lowest_set_bit(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "bsf", 8, 0, 0x10)
                self.assertEqual(machine.regs[tool.RAX], 4)
                self.assertFalse(machine.zf)
                machine = run(tool, "bsf", 8, 0, 1 << 63)
                self.assertEqual(machine.regs[tool.RAX], 63)
                machine = run(tool, "bsf", 8, 0, 0xF0)
                self.assertEqual(machine.regs[tool.RAX], 4)

    def test_bsf_of_zero_keeps_the_destination_or_halts(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                try:
                    machine = run(tool, "bsf", 8, 0xDEADBEEF, 0)
                except tool.Halt:
                    continue
                self.assertTrue(machine.zf)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF)

    def test_bsf_widths_and_tzcnt_control(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "bsf", 4, 0xDEADBEEF12345678,
                               0xFFFFFFFF00010000)
                self.assertEqual(machine.regs[tool.RAX], 16)
                machine = run(tool, "bsf", 2, 0xDEADBEEF12345678,
                               0xFFFFFFFFFFFF0100)
                self.assertEqual(machine.regs[tool.RAX], 0xDEADBEEF12340008)
                machine = run(tool, "tzcnt", 8, 0, 0)
                self.assertEqual(machine.regs[tool.RAX], 64)
                self.assertTrue(machine.cf)


if __name__ == "__main__":
    unittest.main()

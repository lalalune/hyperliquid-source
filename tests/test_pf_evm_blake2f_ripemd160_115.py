import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115  # noqa: E402
import ripemd160_precompile_115  # noqa: E402

TOOLS = (evm_blake2f_compress115, ripemd160_precompile_115)


class _Image:
    def relative(self):
        return {}


def run(tool, op, width, rax, rbx, pf):
    machine = tool.Machine(_Image())
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.pf = pf
    machine.step(tool.Insn(0, 2, op, ("r", tool.RAX), ("r", tool.RBX),
                           width=width))
    return machine


class ParityFlagTests(unittest.TestCase):
    def test_add_sets_pf_from_low_byte(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 1 + 1 = 2 (one set bit, odd) -> PF clear, even if stale set.
                machine = run(tool, "add", 8, 1, 1, True)
                self.assertEqual(machine.regs[tool.RAX], 2)
                self.assertFalse(machine.pf)
                # 0xff + 0 = 0xff (eight set bits, even) -> PF set.
                machine = run(tool, "add", 8, 0xFF, 0, False)
                self.assertTrue(machine.pf)

    def test_logic_and_cmp_set_pf_from_low_byte_only(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # xor result 0x100: low byte 0x00 -> PF set.
                machine = run(tool, "xor", 8, 0x1FF, 0xFF, False)
                self.assertEqual(machine.regs[tool.RAX], 0x100)
                self.assertTrue(machine.pf)
                # cmp 3 - 0 = 3 (two set bits, even) -> PF set, no writeback.
                machine = run(tool, "cmp", 8, 3, 0, False)
                self.assertEqual(machine.regs[tool.RAX], 3)
                self.assertTrue(machine.pf)
                # test 0x02 & 0xff = 2 (odd) -> PF clear.
                machine = run(tool, "test", 8, 0x02, 0xFF, True)
                self.assertFalse(machine.pf)

    def test_inc_dec_neg_set_pf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "inc", 8, 1, 0, True)
                self.assertFalse(machine.pf)  # 2 is odd parity
                machine = run(tool, "dec", 8, 1, 0, False)
                self.assertTrue(machine.pf)  # 0 is even parity
                # neg 2 -> 0xfe low byte (7 set bits, odd) -> PF clear.
                machine = run(tool, "neg", 8, 2, 0, True)
                self.assertFalse(machine.pf)


if __name__ == "__main__":
    unittest.main()

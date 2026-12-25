import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115  # noqa: E402
import mid_market_order_builder_115  # noqa: E402

TOOLS = (bridge_eth_event_wire_115, mid_market_order_builder_115)


def run2(tool, width, left, right, cf=False, of=False):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = left
    machine.regs[tool.RBX] = right
    machine.cf, machine.of = cf, of
    machine.step(tool.Insn(0, 3, "imul2", ("r", tool.RAX),
                           ("r", tool.RBX), width=width))
    return machine


def run3(tool, width, left, imm, cf=False, of=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = left
    machine.cf, machine.of = cf, of
    machine.step(tool.Insn(0, 4, "imul3", ("r", tool.RAX),
                           ("r", tool.RBX), width=width, target=imm))
    return machine


class Imul23FlagTests(unittest.TestCase):
    def test_imul2_overflow_sets_cf_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 0x40000000 * 4 does not fit a signed dword.
                machine = run2(tool, 4, 0x40000000, 4)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)
                # -2 * 0x40000000 = -2**31 fits exactly: no overflow,
                # and stale CF/OF must be cleared.
                machine = run2(tool, 4, 0xFFFFFFFE, 0x40000000,
                               cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], 0x80000000)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_imul2_qword_sign(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run2(tool, 8, (1 << 64) - 3, 5, cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], (1 << 64) - 15)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                machine = run2(tool, 8, 1 << 62, 4)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)

    def test_imul3_overflow_sets_cf_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run3(tool, 4, 0x20000000, 8)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)
                # Negative immediate, product fits: clears stale flags.
                machine = run3(tool, 4, 7, -6, cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFFD6)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)

    def test_imul3_qword(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run3(tool, 8, (1 << 64) - 2, -3, cf=True, of=True)
                self.assertEqual(machine.regs[tool.RAX], 6)
                self.assertFalse(machine.cf)
                self.assertFalse(machine.of)
                machine = run3(tool, 8, 1 << 63, -1)
                self.assertEqual(machine.regs[tool.RAX], 1 << 63)
                self.assertTrue(machine.cf)
                self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()

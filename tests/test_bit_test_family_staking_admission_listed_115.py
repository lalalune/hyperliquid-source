import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402

TOOLS = (staking_admission_gate115, staking_listed_set115)


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(tool, op, width, rax, bit_operand):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = bit_operand[1] if bit_operand[0] == "r" else 0
    machine.step(tool.Insn(0, 5, op, ("r", tool.RAX), bit_operand,
                           width=width))
    return machine


class BitTestFamilyTests(unittest.TestCase):
    def test_decode_register_forms(self):
        # Intel SDM: 0F A3 BT, 0F AB BTS, 0F B3 BTR, 0F BB BTC.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for opcode, op in ((0xA3, "bt"), (0xAB, "btsr"),
                                   (0xB3, "btr"), (0xBB, "btc")):
                    row = tool.decode(window([0x48, 0x0F, opcode, 0xD8]), 0)
                    self.assertEqual((row.op, row.width), (op, 8))

    def test_decode_immediate_forms(self):
        # 0F BA /4 BT, /5 BTS, /6 BTR, /7 BTC imm8.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for modrm, op in ((0xE0, "bt"), (0xE8, "btsr"),
                                  (0xF0, "btr"), (0xF8, "btc")):
                    row = tool.decode(
                        window([0x48, 0x0F, 0xBA, modrm, 0x03]), 0)
                    self.assertEqual((row.op, row.b), (op, ("i", 3)))

    def test_bt_sets_cf_without_writing(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "bt", 8, 0xFF, ("r", 3))
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)
                machine = run(tool, "bt", 8, 0xF7, ("i", 3))
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)

    def test_btr_clears_and_btc_complements(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "btr", 8, 0xFF, ("r", 3))
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                machine = run(tool, "btr", 4, 0xFFFFFFFF, ("i", 34))
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFFFB)
                machine = run(tool, "btc", 8, 0xFF, ("r", 3))
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                machine = run(tool, "btc", 8, 0xF7, ("i", 3))
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)

    def test_bts_control(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "btsr", 8, 0xF7, ("i", 3))
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFF)


if __name__ == "__main__":
    unittest.main()

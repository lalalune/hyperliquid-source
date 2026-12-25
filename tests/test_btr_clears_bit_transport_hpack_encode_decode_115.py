import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115  # noqa: E402
import transport_hpack_encode_115  # noqa: E402

TOOLS = (transport_hpack_encode_115, transport_hpack_decode_115)


def run(tool, width, value, bit):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = value
    machine.regs[tool.RBX] = bit
    machine.step(tool.Insn(0, 3, "btr", ("r", tool.RAX),
                           ("r", tool.RBX), width=width))
    return machine


class BtrClearsBitTests(unittest.TestCase):
    def test_set_bit_is_reported_in_cf_and_cleared(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # BTR copies the selected bit to CF and clears it in the
                # destination, like BTS (btsr here) sets it.
                machine = run(tool, 4, 0xFF, 3)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xF7)
                machine = run(tool, 8, (1 << 63) | 1, 63)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 1)

    def test_clear_bit_clears_cf_and_leaves_value(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, 2, 0x8001, 1)
                self.assertFalse(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0x8001)

    def test_bit_index_is_masked_to_width(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # Register-form BTR masks the bit offset to the operand
                # width: bit 34 of a dword selects bit 2.
                machine = run(tool, 4, 0xFFFFFFFF, 34)
                self.assertTrue(machine.cf)
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFFFB)


if __name__ == "__main__":
    unittest.main()

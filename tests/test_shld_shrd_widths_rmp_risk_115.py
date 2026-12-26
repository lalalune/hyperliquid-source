import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import risk_outcome_set_115  # noqa: E402
import rmp_map_pairs_115  # noqa: E402

TOOLS = (rmp_map_pairs_115, risk_outcome_set_115)


class Image:
    def __init__(self, code):
        self._code = bytes(code) + bytes(16)

    def code(self, va, count):
        return self._code[va:va + count]

    def section_of(self, va):
        return (None, None)


def run(tool, code, regs):
    machine = tool.Machine(Image(code))
    for index, value in regs.items():
        machine.regs[index] = value
    machine.step(0)
    return machine


class ShldShrdWidthTests(unittest.TestCase):
    def test_shld_shrd_32_bit_imm_and_cl(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # shld eax, ebx, 4: fill low bits from ebx's high bits
                machine = run(tool, [0x0F, 0xA4, 0xD8, 0x04],
                              {0: 0x89ABCDEF, 3: 0xF1234567})
                self.assertEqual(machine.regs[0], 0x9ABCDEFF)
                self.assertFalse(machine.cf)  # last bit out is eax bit 28 = 0
                # shrd eax, ebx, cl with cl=4: fill high bits from ebx's low bits
                machine = run(tool, [0x0F, 0xAD, 0xD8],
                              {0: 0x89ABCDEF, 3: 0xF1234567, 1: 4})
                self.assertEqual(machine.regs[0], 0x789ABCDE)
                self.assertTrue(machine.cf)  # last bit out is eax bit 3 = 1
                # count is masked to 5 bits at 32-bit width: imm 0x24 acts as 4
                machine = run(tool, [0x0F, 0xA4, 0xD8, 0x24],
                              {0: 0x89ABCDEF, 3: 0xF1234567})
                self.assertEqual(machine.regs[0], 0x9ABCDEFF)

    def test_shld_shrd_16_bit_preserves_upper_bits(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, [0x66, 0x0F, 0xA4, 0xD8, 0x04],
                              {0: 0x11112222333389AB, 3: 0xF123})
                self.assertEqual(machine.regs[0], 0x1111222233339ABF)
                machine = run(tool, [0x66, 0x0F, 0xAD, 0xD8],
                              {0: 0x11112222333389AB, 3: 0xF123, 1: 4})
                self.assertEqual(machine.regs[0], 0x111122223333389A)
                self.assertTrue(machine.cf)

    def test_count_zero_keeps_flags_and_64_bit_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(Image([0x0F, 0xAC, 0xD8, 0x20]))
                machine.regs[0] = 0x89ABCDEF
                machine.regs[3] = 0xF1234567
                machine.cf = True
                machine.step(0)  # imm 0x20 masks to count 0 at 32-bit width
                self.assertEqual(machine.regs[0], 0x89ABCDEF)
                self.assertTrue(machine.cf)
                # 64-bit form keeps its existing semantics
                machine = run(tool, [0x48, 0x0F, 0xA4, 0xD8, 0x04],
                              {0: 0x89ABCDEF01234567, 3: 0xF123456789ABCDEF})
                self.assertEqual(machine.regs[0], 0x9ABCDEF01234567F)
                self.assertFalse(machine.cf)


if __name__ == "__main__":
    unittest.main()

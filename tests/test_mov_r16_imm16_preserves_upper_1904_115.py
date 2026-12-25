"""66 B8-BF (mov r16, imm16) must preserve bits 63:16 of the destination.

Both evaluators decode the 2-byte immediate but wrote the register at
32-bit width, zero-extending and clobbering bits 63:16. A 16-bit operand
write leaves the upper 48 bits unchanged (unlike a 32-bit write).
"""
import pathlib
import sys
import types
import unittest

TOOLS = pathlib.Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
for stub in ("elf_index", "fde_extents"):
    sys.modules.setdefault(stub, types.ModuleType(stub))

import re015_signed_action_rmp_115 as re015  # noqa: E402
import re11_context_memory_log115 as re11  # noqa: E402


class Image:
    def __init__(self, code):
        self._code = code

    def code(self, va, count):
        return (self._code + bytes(16))[:count]


class MovR16Imm16Test(unittest.TestCase):
    def run_one(self, module, code, preset):
        machine = module.Machine(Image(code))
        machine.regs[0] = preset
        machine.step(0)
        return machine.regs[0]

    def test_mov_ax_imm16_preserves_upper(self):
        for module in (re11, re015):
            with self.subTest(module=module.__name__):
                # 66 b8 34 12 = mov ax, 0x1234
                got = self.run_one(module, bytes([0x66, 0xB8, 0x34, 0x12]),
                                   0xAABBCCDD_EEFF0011)
                self.assertEqual(got, 0xAABBCCDD_EEFF1234)

    def test_mov_eax_imm32_still_zero_extends(self):
        for module in (re11, re015):
            with self.subTest(module=module.__name__):
                # b8 78 56 34 12 = mov eax, 0x12345678
                got = self.run_one(module, bytes([0xB8, 0x78, 0x56, 0x34, 0x12]),
                                   0xAABBCCDD_EEFF0011)
                self.assertEqual(got, 0x00000000_12345678)


if __name__ == "__main__":
    unittest.main()

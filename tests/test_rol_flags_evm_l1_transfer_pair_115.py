import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_l1_to_evm_transfer_115  # noqa: E402
import evm_l1_transfer_json_115  # noqa: E402

TOOLS = (evm_l1_to_evm_transfer_115, evm_l1_transfer_json_115)


class FakeImage:
    relative = {}

    def __init__(self, code):
        self._code = bytes(code) + bytes(16)

    def code(self, va, n):
        return self._code[va:va + n]

    def section_of(self, va):
        return (None, None)

    def read(self, va, n):
        return bytes(n)


def run_rol(tool, code, rax, cf=False):
    m = tool.Machine(FakeImage(code))
    m.regs[0] = rax
    m.cf = cf
    m.of = None
    m.step(0)
    return m


class RolFlagsTests(unittest.TestCase):
    def test_rol1_sets_cf_and_of(self):
        # d1 c0 = rol eax, 1 ; 0x80000001 -> 3, CF=1 (LSB of result), OF=MSB^CF=1
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run_rol(tool, [0xD1, 0xC0], 0x80000001)
                self.assertEqual(m.regs[0], 3)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)
                # 0x40000000 -> 0x80000000, CF=0, OF=1
                m = run_rol(tool, [0xD1, 0xC0], 0x40000000, cf=True)
                self.assertEqual(m.regs[0], 0x80000000)
                self.assertFalse(m.cf)
                self.assertTrue(m.of)

    def test_rol_imm_full_turn_and_past_width(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 66 c1 c0 10 = rol ax, 16 (full turn): value unchanged, CF=LSB
                m = run_rol(tool, [0x66, 0xC1, 0xC0, 16], 0x123456789ABCDEF1)
                self.assertEqual(m.regs[0] & 0xFFFF, 0xDEF1)
                self.assertTrue(m.cf)
                # 66 c1 c0 11 = rol ax, 17 == rol ax, 1 (count masked to 5 bits,
                # rotate taken modulo the operand width; must not crash)
                m = run_rol(tool, [0x66, 0xC1, 0xC0, 17], 0x8001)
                self.assertEqual(m.regs[0] & 0xFFFF, 3)
                self.assertTrue(m.cf)
                # c0 c0 09 = rol al, 9 == rol al, 1
                m = run_rol(tool, [0xC0, 0xC0, 9], 0x81)
                self.assertEqual(m.regs[0] & 0xFF, 3)
                self.assertTrue(m.cf)

    def test_rol_count_zero_preserves_flags(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run_rol(tool, [0xC1, 0xC0, 0], 0x80000001, cf=True)
                self.assertEqual(m.regs[0], 0x80000001)
                self.assertTrue(m.cf)
                # count masked to zero (32 & 31) also leaves flags alone
                m = run_rol(tool, [0xC1, 0xC0, 32], 0x80000001, cf=False)
                self.assertEqual(m.regs[0], 0x80000001)
                self.assertFalse(m.cf)


if __name__ == "__main__":
    unittest.main()

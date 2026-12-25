import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import gas_auction_price  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115)


def run(tool, code, rax=0, rbx=0, rdx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RDX] = rdx
    machine.step(row)
    return machine


class Imul1IdivTests(unittest.TestCase):
    def test_imul_ebx_negative(self):
        # F7 EB: imul ebx. -3 * 7 = -21, sign-extended into EDX.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f7eb", rax=(-3) & 0xFFFFFFFF, rbx=7)
                self.assertEqual(m.regs[tool.RAX], (-21) & 0xFFFFFFFF)
                self.assertEqual(m.regs[tool.RDX], 0xFFFFFFFF)
                self.assertFalse(m.cf)

    def test_imul_ebx_overflow_sets_cf_of(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f7eb", rax=0x40000000, rbx=4)
                self.assertEqual(m.regs[tool.RAX], 0)
                self.assertEqual(m.regs[tool.RDX], 1)
                self.assertTrue(m.cf)
                self.assertTrue(m.of)

    def test_imul_bl_byte(self):
        # F6 EB: imul bl. AL=-3, BL=7 -> AX=-21, RDX untouched.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f6eb", rax=0x1234FD, rbx=7, rdx=0x99)
                self.assertEqual(m.regs[tool.RAX] & 0xFFFF, (-21) & 0xFFFF)
                self.assertEqual(m.regs[tool.RDX], 0x99)

    def test_idiv_ebx_negative_truncates_toward_zero(self):
        # F7 FB: idiv ebx. -22 / 7 = -3 remainder -1.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f7fb", rax=(-22) & 0xFFFFFFFF, rdx=0xFFFFFFFF, rbx=7)
                self.assertEqual(m.regs[tool.RAX], (-3) & 0xFFFFFFFF)
                self.assertEqual(m.regs[tool.RDX], (-1) & 0xFFFFFFFF)

    def test_idiv_bl_byte(self):
        # F6 FB: idiv bl. AX=-22, BL=7 -> AL=-3, AH=-1, RDX untouched.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f6fb", rax=0x1234FFEA, rbx=7, rdx=0x99)
                self.assertEqual(m.regs[tool.RAX], 0x1234FFFD)
                self.assertEqual(m.regs[tool.RDX], 0x99)

    def test_idiv_by_zero_halts(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "f7fb", rax=1, rbx=0)

    def test_mul_div_siblings_unchanged(self):
        # F7 E3 mul ebx, F7 F3 div ebx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                self.assertEqual(run(tool, "f7e3", rax=6, rbx=7).regs[tool.RAX], 42)
                m = run(tool, "f7f3", rax=22, rbx=7)
                self.assertEqual((m.regs[tool.RAX], m.regs[tool.RDX]), (3, 1))


if __name__ == "__main__":
    unittest.main()

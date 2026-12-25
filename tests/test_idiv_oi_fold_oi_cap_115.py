import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import oi_cap_predicate_115  # noqa: E402
import oi_fold_scale_115  # noqa: E402

TOOLS = (oi_fold_scale_115, oi_cap_predicate_115)

def run(tool, code, rax=0, rbx=0, rcx=0, rdx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RCX] = rcx
    machine.regs[tool.RDX] = rdx
    machine.step(row)
    return machine


class IdivTests(unittest.TestCase):
    def test_idiv_ebx_negative_dividend(self):
        # F7 FB: idiv ebx. EDX:EAX = -100, divisor 7: q=-14, r=-2
        # (truncation toward zero, remainder takes dividend sign).
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "f7fb", rax=(1 << 32) - 100, rbx=7, rdx=(1 << 32) - 1)
                self.assertEqual(machine.regs[tool.RAX], (1 << 32) - 14)
                self.assertEqual(machine.regs[tool.RDX], (1 << 32) - 2)

    def test_idiv_ebx_negative_divisor(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "f7fb", rax=100, rbx=(1 << 32) - 7, rdx=0)
                self.assertEqual(machine.regs[tool.RAX], (1 << 32) - 14)
                self.assertEqual(machine.regs[tool.RDX], 2)

    def test_idiv_bl_byte_uses_ax(self):
        # F6 FB: idiv bl. AX = -100, divisor 7: AL=-14, AH=-2.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "f6fb", rax=(1 << 16) - 100, rbx=7, rdx=0x1234)
                self.assertEqual(machine.regs[tool.RAX] & 0xFFFF, 0xFEF2)
                self.assertEqual(machine.regs[tool.RDX], 0x1234)

    def test_idiv_rbx_qword(self):
        # 48 F7 FB: idiv rbx. RDX:RAX = -100, divisor 7.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "48f7fb", rax=(1 << 64) - 100, rbx=7, rdx=(1 << 64) - 1)
                self.assertEqual(machine.regs[tool.RAX], (1 << 64) - 14)
                self.assertEqual(machine.regs[tool.RDX], (1 << 64) - 2)

    def test_idiv_by_zero_halts(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "f7fb", rax=100, rbx=0, rdx=0)

    def test_idiv_overflow_halts(self):
        # INT_MIN / -1 does not fit the quotient.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "f7fb", rax=1 << 31, rbx=(1 << 32) - 1, rdx=(1 << 32) - 1)

    def test_div_sibling_unchanged(self):
        # F7 F3: div ebx.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "f7f3", rax=100, rbx=7, rdx=0)
                self.assertEqual(machine.regs[tool.RAX], 14)
                self.assertEqual(machine.regs[tool.RDX], 2)


if __name__ == "__main__":
    unittest.main()

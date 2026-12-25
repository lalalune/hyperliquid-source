import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115  # noqa: E402
import qty_map_entry_115  # noqa: E402

TOOLS = (qty_map_entry_115, bridge_eth_event_wire_115)

def run(tool, code, rax=0, rbx=0, rdx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.regs[tool.RDX] = rdx
    machine.step(row)
    return machine


class IdivTests(unittest.TestCase):
    def test_idiv_ebx_negative_dividend(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f7fb", rax=(1 << 32) - 100, rbx=7, rdx=(1 << 32) - 1)
                self.assertEqual(m.regs[tool.RAX], (1 << 32) - 14)
                self.assertEqual(m.regs[tool.RDX], (1 << 32) - 2)

    def test_idiv_bl_byte_uses_ax(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f6fb", rax=(1 << 16) - 100, rbx=7, rdx=0x1234)
                self.assertEqual(m.regs[tool.RAX] & 0xFFFF, 0xFEF2)
                self.assertEqual(m.regs[tool.RDX], 0x1234)

    def test_idiv_rbx_qword_and_word(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "48f7fb", rax=(1 << 64) - 100, rbx=7, rdx=(1 << 64) - 1)
                self.assertEqual(m.regs[tool.RAX], (1 << 64) - 14)
                self.assertEqual(m.regs[tool.RDX], (1 << 64) - 2)
                # 66 F7 FB: idiv bx, DX:AX = -100, divisor 7.
                m = run(tool, "66f7fb", rax=(1 << 16) - 100, rbx=7, rdx=(1 << 16) - 1)
                self.assertEqual(m.regs[tool.RAX] & 0xFFFF, (1 << 16) - 14)
                self.assertEqual(m.regs[tool.RDX] & 0xFFFF, (1 << 16) - 2)

    def test_idiv_by_zero_and_overflow_halt(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                with self.assertRaises(tool.Halt):
                    run(tool, "f7fb", rax=100, rbx=0)
                with self.assertRaises(tool.Halt):
                    run(tool, "f7fb", rax=1 << 31, rbx=(1 << 32) - 1, rdx=(1 << 32) - 1)

    def test_div_sibling_unchanged(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m = run(tool, "f7f3", rax=100, rbx=7)
                self.assertEqual((m.regs[tool.RAX], m.regs[tool.RDX]), (14, 2))


if __name__ == "__main__":
    unittest.main()

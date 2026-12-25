import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import gas_auction_price  # noqa: E402
import funding_premium115  # noqa: E402

TOOLS = (gas_auction_price, funding_premium115)


def run(tool, code, rax=0, rbx=0):
    blob = bytes.fromhex(code).ljust(16, b"\x90")
    row = tool.decode(lambda va, n: blob[:n], 0)
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    machine.regs[tool.RBX] = rbx
    machine.step(row)
    return machine


class MovsxTests(unittest.TestCase):
    def check(self, code, rax, rbx, expected):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, code=code):
                machine = run(tool, code, rax, rbx)
                self.assertEqual(machine.regs[tool.RAX], expected)

    def test_movsx_byte_to_dword_sign_extends(self):
        # 0F BE C3: movsx eax, bl; a 32-bit destination zeroes the top half.
        self.check("0fbec3", 0xFFFFFFFFFFFFFFFF, 0x80, 0xFFFFFF80)
        self.check("0fbec3", 0xFFFFFFFFFFFFFFFF, 0x7F, 0x0000007F)

    def test_movsx_byte_to_qword_sign_extends(self):
        # 48 0F BE C3: movsx rax, bl.
        self.check("480fbec3", 0, 0xFF, 0xFFFFFFFFFFFFFFFF)
        self.check("480fbec3", 0, 0x7F, 0x7F)

    def test_movsx_word_source(self):
        # 0F BF C3 / 48 0F BF C3: movsx eax/rax, bx.
        self.check("0fbfc3", 0xFFFFFFFFFFFFFFFF, 0x8001, 0xFFFF8001)
        self.check("480fbfc3", 0, 0x7FFF, 0x7FFF)
        self.check("480fbfc3", 0, 0xFFFF, 0xFFFFFFFFFFFFFFFF)

    def test_movsx_word_destination_preserves_upper_bits(self):
        # 66 0F BE C3: movsx ax, bl leaves bits above AX untouched.
        self.check("660fbec3", 0x123456789ABCDEF0, 0x80,
                   0x123456789ABCFF80)

    def test_movsx_memory_source(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.regs[tool.RBX] = tool.HEAP_BASE
                machine.memory.write(tool.HEAP_BASE, 1, 0x80)
                blob = bytes.fromhex("0fbe03").ljust(16, b"\x90")
                machine.step(tool.decode(lambda va, n: blob[:n], 0))
                self.assertEqual(machine.regs[tool.RAX], 0xFFFFFF80)

    def test_movsx_high_byte_source_rejected_without_rex(self):
        # 0F BE C4 would read AH; with any REX it reads SPL instead.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                blob = bytes.fromhex("0fbec4").ljust(16, b"\x90")
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(lambda va, n: blob[:n], 0)
                blob = bytes.fromhex("400fbec4").ljust(16, b"\x90")
                row = tool.decode(lambda va, n: blob[:n], 0)
                self.assertEqual(row.op, "movsx")

    def test_movzx_sibling_unchanged(self):
        self.check("0fb6c3", 0xFFFFFFFFFFFFFFFF, 0x80, 0x80)


if __name__ == "__main__":
    unittest.main()

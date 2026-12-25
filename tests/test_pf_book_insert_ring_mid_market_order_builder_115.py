import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import mid_market_order_builder_115  # noqa: E402

TOOLS = (book_insert_ring_115, mid_market_order_builder_115)


def run(tool, op, rax, imm, width=8):
    machine = tool.Machine(None)
    machine.regs[tool.RAX] = rax
    # Start from the wrong PF so a stale flag cannot pass by accident.
    machine.pf = None
    machine.step(tool.Insn(0, 3, op, ("r", tool.RAX),
                           ("i", imm) if imm is not None else None,
                           width=width))
    return machine


class PfTests(unittest.TestCase):
    def test_alu_ops_set_pf_from_result_low_byte(self):
        # (op, rax, imm, expected PF): PF is even parity of result & 0xff.
        cases = [
            ("add", 1, 2, True),     # 3: two set bits, even parity
            ("add", 1, 1, False),    # 2: one set bit, odd parity
            ("sub", 3, 1, False),    # 2
            ("cmp", 3, 1, False),    # 2, rax unchanged
            ("xor", 0xFF, 0, True),  # 0xff: 8 bits
            ("and", 0x0F, 0xFF, True),
            ("or", 0x01, 0x02, True),   # 3
            ("test", 0x0F, 0xFF, True),
            ("inc", 2, None, True),   # 3
            ("dec", 3, None, False),  # 2
            ("neg", 1, None, True),   # 0xff low byte
        ]
        for tool in TOOLS:
            for op, rax, imm, expected in cases:
                with self.subTest(tool=tool.__name__, op=op):
                    machine = run(tool, op, rax, imm)
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.condition(10), expected)  # jp

    def test_pf_uses_only_low_byte_at_any_width(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 0x100: low byte 0x00 has even parity even though the
                # full result has a single set bit.
                machine = run(tool, "add", 0xFF, 1)
                self.assertEqual(machine.regs[tool.RAX], 0x100)
                self.assertTrue(machine.pf)
                machine = run(tool, "add", 0xFF, 1, width=1)
                self.assertEqual(machine.regs[tool.RAX], 0)
                self.assertTrue(machine.pf)


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_slab_link_115  # noqa: E402
import twap_slice_115  # noqa: E402

TOOLS = (twap_slice_115, book_slab_link_115)


def run(tool, op, rax, imm=None, width=8):
    machine = tool.Machine(None)
    machine.regs[0] = rax  # RAX
    machine.pf = None  # a stale flag cannot pass by accident
    machine.step(tool.Insn(0, 3, op, ("r", 0),
                           ("i", imm) if imm is not None else None,
                           width=width))
    return machine


class PfTests(unittest.TestCase):
    def test_alu_ops_set_pf_from_result_low_byte(self):
        # PF is even parity of result & 0xff.
        cases = [
            ("add", 1, 2, True),    # 3: two set bits
            ("add", 1, 1, False),   # 2: one set bit
            ("sub", 3, 1, False),   # 2
            ("cmp", 3, 1, False),   # 2
            ("xor", 0xFF, 0, True),   # 8 set bits
            ("and", 0x0F, 0xFF, True),  # 4 set bits
            ("or", 0x01, 0x02, True),   # 3
            ("test", 0x0F, 0xFF, True),
            ("inc", 2, None, True),   # 3
            ("dec", 3, None, False),  # 2
            ("neg", 1, None, True),   # 0xff low byte
            ("add", 0xFF, 1, True),  # 0x100: low byte 0
        ]
        for tool in TOOLS:
            for op, rax, imm, expected in cases:
                with self.subTest(tool=tool.__name__, op=op, rax=rax, imm=imm):
                    machine = run(tool, op, rax, imm)
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.condition(10), expected)  # jp
                    self.assertEqual(machine.condition(11), not expected)  # jnp

    def test_pf_uses_low_byte_only(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 0x101 has two set bits overall but low byte 0x01: PF=0.
                machine = run(tool, "add", 0x100, 1)
                self.assertFalse(machine.pf)
                # Byte-width wrap: 0xff + 1 = 0, PF=1.
                machine = run(tool, "add", 0xFF, 1, width=1)
                self.assertTrue(machine.pf)


if __name__ == "__main__":
    unittest.main()

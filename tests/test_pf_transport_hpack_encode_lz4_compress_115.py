import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_encode_115  # noqa: E402
import transport_lz4_compress_115  # noqa: E402

TOOLS = (transport_hpack_encode_115, transport_lz4_compress_115)


class PfTests(unittest.TestCase):
    def test_alu_ops_set_pf_from_result_low_byte(self):
        # PF is even parity of result & 0xff; jp is condition code 10.
        cases = [
            ("add", 1, 2, True),    # 3: two set bits
            ("add", 1, 1, False),   # 2: one set bit
            ("sub", 3, 1, False),
            ("cmp", 3, 1, False),
            ("xor", 0xFF, 0, True),   # 8 set bits
            ("and", 0x0F, 0xFF, True),  # 4 set bits
            ("or", 0x01, 0x02, True),
            ("test", 0x0F, 0xFF, True),
            ("test", 0x01, 0xFF, False),
            ("inc", 2, None, True),
            ("dec", 3, None, False),
            ("neg", 1, None, True),  # 0xff low byte
            ("add", 0xFF, 1, True),  # 0x100: low byte 0
        ]
        for tool in TOOLS:
            for op, rax, imm, expected in cases:
                with self.subTest(tool=tool.__name__, op=op, rax=rax, imm=imm):
                    machine = tool.Machine(None)
                    machine.regs[tool.RAX] = rax
                    machine.pf = None  # a stale flag cannot pass by accident
                    machine.step(tool.Insn(0, 3, op, ("r", tool.RAX),
                                           ("i", imm) if imm is not None else None,
                                           width=8))
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.condition(10), expected)  # jp
                    self.assertEqual(machine.condition(11), not expected)  # jnp


if __name__ == "__main__":
    unittest.main()

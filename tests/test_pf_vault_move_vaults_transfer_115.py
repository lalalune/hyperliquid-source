import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_move_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402


class PfTests(unittest.TestCase):
    def test_vault_move_alu_helpers_set_pf_from_result_low_byte(self):
        # (helper, args, expected PF): PF is even parity of result & 0xff.
        cases = [
            ("flags_add", (1, 2, 64), True),    # 3: two set bits
            ("flags_add", (1, 1, 64), False),   # 2: one set bit
            ("flags_sub", (3, 1, 64), False),   # 2
            ("flags_logic", (0xFF, 64), True),  # 8 set bits
            ("flags_logic", (0x0F, 64), True),  # 4 set bits
            ("flags_logic", (0x01, 64), False),
            ("flags_adc", (1, 1, 64), True),    # 1+1+CF(1) = 3
            ("flags_sbb", (3, 0, 64), False),   # 3-0-CF(1) = 2
            ("flags_add", (0xFF, 1, 64), True),  # 0x100: low byte 0
            ("flags_add", (0xFF, 1, 8), True),   # wraps to 0
        ]
        for helper, args, expected in cases:
            with self.subTest(helper=helper, args=args):
                machine = vault_move_115.Machine(None)
                machine.cf = True
                machine.pf = None  # a stale flag cannot pass by accident
                getattr(machine, helper)(*args)
                self.assertEqual(machine.pf, expected)
                self.assertEqual(machine.cond(10, 0), expected)  # jp

    def test_vaults_transfer_alu_ops_set_pf_from_result_low_byte(self):
        tool = vaults_transfer_wrappers_115
        cases = [
            ("add", 1, 2, True),
            ("add", 1, 1, False),
            ("sub", 3, 1, False),
            ("cmp", 3, 1, False),
            ("xor", 0xFF, 0, True),
            ("and", 0x0F, 0xFF, True),
            ("or", 0x01, 0x02, True),
            ("test", 0x0F, 0xFF, True),
            ("inc", 2, None, True),
            ("dec", 3, None, False),
            ("neg", 1, None, True),  # 0xff low byte
            ("add", 0xFF, 1, True),  # 0x100: low byte 0
        ]
        for op, rax, imm, expected in cases:
            with self.subTest(op=op, rax=rax, imm=imm):
                machine = tool.Machine(None)
                machine.regs[tool.RAX] = rax
                machine.pf = None
                machine.step(tool.Insn(0, 3, op, ("r", tool.RAX),
                                       ("i", imm) if imm is not None else None,
                                       width=8))
                self.assertEqual(machine.pf, expected)
                self.assertEqual(machine.condition(10), expected)  # jp


if __name__ == "__main__":
    unittest.main()

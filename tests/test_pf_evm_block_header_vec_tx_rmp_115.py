import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_block_header_vec_115  # noqa: E402
import evm_tx_rmp_structs_115  # noqa: E402

TOOLS = (evm_block_header_vec_115, evm_tx_rmp_structs_115)


class PfTests(unittest.TestCase):
    def test_alu_helpers_set_pf_from_result_low_byte(self):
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
        for tool in TOOLS:
            for helper, args, expected in cases:
                with self.subTest(tool=tool.__name__, helper=helper, args=args):
                    machine = tool.Machine(None)
                    machine.cf = True
                    machine.pf = None  # a stale flag cannot pass by accident
                    getattr(machine, helper)(*args)
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.cond(10, 0), expected)       # jp
                    self.assertEqual(machine.cond(11, 0), not expected)   # jnp

    def test_cond_parity_without_defining_op_fails(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.pf = None
                with self.assertRaises(Exception):
                    machine.cond(10, 0)


if __name__ == "__main__":
    unittest.main()

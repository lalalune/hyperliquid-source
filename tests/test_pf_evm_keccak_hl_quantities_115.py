import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_keccak_ripemd_115  # noqa: E402
import hl_quantities_ring_map_115  # noqa: E402


class PfTests(unittest.TestCase):
    def test_alu_helpers_set_pf_from_result_low_byte(self):
        for module in (evm_keccak_ripemd_115, hl_quantities_ring_map_115):
            # (helper, args, expected PF): PF is even parity of result & 0xff.
            cases = [
                ("set_logic", (0x03, 8), True),   # two set bits
                ("set_logic", (0x02, 8), False),  # one set bit
                ("set_logic", (0xFF, 8), True),   # eight set bits
                ("set_logic", (0x100, 8), True),  # low byte 0
                ("add_sub", (1, 2, 0, 8, False), True),    # 3
                ("add_sub", (1, 1, 0, 8, False), False),   # 2
                ("add_sub", (3, 1, 0, 8, True), False),    # 2
                ("add_sub", (0xFF, 1, 0, 8, False), True),  # 0x100: low byte 0
                ("add_sub", (1, 1, 1, 8, False), True),    # adc-style carry: 3
                ("add_sub", (3, 0, 1, 8, True), False),    # sbb-style borrow: 2
            ]
            for helper, args, expected in cases:
                with self.subTest(module=module.__name__, helper=helper, args=args):
                    machine = module.Machine.__new__(module.Machine)
                    machine.pf = None  # a stale flag cannot pass by accident
                    getattr(machine, helper)(*args)
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.condition(10), expected)  # jp
                    self.assertEqual(machine.condition(11), not expected)  # jnp


if __name__ == "__main__":
    unittest.main()

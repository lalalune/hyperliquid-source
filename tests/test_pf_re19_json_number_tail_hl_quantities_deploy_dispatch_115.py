import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hl_quantities_deploy_dispatch_115  # noqa: E402
import re19_json_number_tail_115  # noqa: E402

TOOLS = (re19_json_number_tail_115, hl_quantities_deploy_dispatch_115)


class PfTests(unittest.TestCase):
    def test_set_logic_and_add_sub_set_pf_from_result_low_byte(self):
        # (helper, args, expected PF): PF is even parity of result & 0xff;
        # width is in bytes (1/2/4/8) in both emulators.
        cases = [
            ("set_logic", (0x03, 8), True),    # two set bits
            ("set_logic", (0x02, 8), False),   # one set bit
            ("set_logic", (0xFF, 1), True),    # eight set bits
            ("set_logic", (0x01, 8), False),
            ("set_logic", (0x100, 8), True),   # low byte 0
            ("add_sub", (1, 2, 0, 8, False), True),    # 3
            ("add_sub", (1, 1, 0, 8, False), False),   # 2
            ("add_sub", (1, 1, 1, 8, False), True),    # 1+1+carry = 3
            ("add_sub", (3, 1, 0, 8, True), False),    # 2
            ("add_sub", (3, 0, 1, 8, True), False),    # 3-0-carry = 2
            ("add_sub", (2, 1, 0, 8, True), False),    # 1
            ("add_sub", (0xFF, 1, 0, 1, False), True),  # wraps to 0
        ]
        for tool in TOOLS:
            for helper, args, expected in cases:
                with self.subTest(tool=tool.__name__, helper=helper, args=args):
                    machine = tool.Machine(None)
                    machine.pf = None  # a stale flag cannot pass by accident
                    getattr(machine, helper)(*args)
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.condition(10), expected)      # jp
                    self.assertEqual(machine.condition(11), not expected)  # jnp


if __name__ == "__main__":
    unittest.main()

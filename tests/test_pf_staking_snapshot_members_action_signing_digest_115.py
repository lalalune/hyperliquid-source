import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_signing_digest_115  # noqa: E402
import staking_snapshot_members115  # noqa: E402


class PfTests(unittest.TestCase):
    def test_alu_helpers_set_pf_from_result_low_byte(self):
        for module in (staking_snapshot_members115, action_wire_signing_digest_115):
            cases = [
                ("set_logic", (0x03, 8), True),
                ("set_logic", (0x02, 8), False),
                ("set_logic", (0xFF, 8), True),
                ("set_logic", (0x100, 8), True),
                ("set_logic", (0x101, 8), False),
                ("add_sub", (1, 2, 0, 8, False), True),
                ("add_sub", (1, 1, 0, 8, False), False),
                ("add_sub", (3, 1, 0, 8, True), False),
                ("add_sub", (0xFF, 1, 0, 8, False), True),
                ("add_sub", (1, 1, 1, 8, False), True),
                ("add_sub", (3, 0, 1, 8, True), False),
            ]
            for helper, args, expected in cases:
                with self.subTest(module=module.__name__, helper=helper, args=args):
                    machine = module.Machine.__new__(module.Machine)
                    machine.pf = None
                    getattr(machine, helper)(*args)
                    self.assertEqual(machine.pf, expected)
                    self.assertEqual(machine.condition(10), expected)
                    self.assertEqual(machine.condition(11), not expected)


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bridge_eth_event_wire_115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402


class PfTests(unittest.TestCase):
    def check(self, tool):
        # (call, expected PF): PF is even parity of result & 0xff.
        cases = [
            (lambda m: m.add_sub(1, 2, 0, 8, False), True),    # 3: two set bits
            (lambda m: m.add_sub(1, 1, 0, 8, False), False),   # 2: one set bit
            (lambda m: m.add_sub(3, 1, 0, 8, True), False),    # 2
            (lambda m: m.add_sub(1, 1, 1, 8, False), True),    # adc: 1+1+carry = 3
            (lambda m: m.add_sub(3, 0, 1, 8, True), False),    # sbb: 3-0-carry = 2
            (lambda m: m.add_sub(2, 1, 0, 8, False), True),    # inc 2 -> 3
            (lambda m: m.add_sub(3, 1, 0, 8, True), False),    # dec 3 -> 2
            (lambda m: m.add_sub(0, 1, 0, 8, True), True),     # neg 1: 0xff low byte
            (lambda m: m.add_sub(0xFF, 1, 0, 8, False), True),  # 0x100: low byte 0
            (lambda m: m.add_sub(0xFF, 1, 0, 1, False), True),  # wraps to 0
            (lambda m: m.set_logic(0xFF, 8), True),   # 8 set bits
            (lambda m: m.set_logic(0x0F, 8), True),   # 4 set bits
            (lambda m: m.set_logic(0x01, 8), False),
            (lambda m: m.set_logic(0x100, 8), True),  # low byte 0
            (lambda m: m.set_logic(0, 8), True),
        ]
        for index, (call, expected) in enumerate(cases):
            with self.subTest(tool=tool.__name__, case=index):
                machine = tool.Machine(None)
                machine.pf = None  # a stale flag cannot pass by accident
                call(machine)
                self.assertEqual(machine.pf, expected)
                self.assertEqual(machine.condition(10), expected)  # jp
                self.assertEqual(machine.condition(11), not expected)  # jnp

    def test_bridge_eth_event_wire_alu_helpers_set_pf(self):
        self.check(bridge_eth_event_wire_115)

    def test_vault_withdraw_gate_alu_helpers_set_pf(self):
        self.check(vault_withdraw_gate_115)


if __name__ == "__main__":
    unittest.main()

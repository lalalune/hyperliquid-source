import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_wei_user_record_115  # noqa: E402
import send_to_evm_data_json_115  # noqa: E402

TOOLS = (evm_wei_user_record_115, send_to_evm_data_json_115)


def machine(tool):
    m = tool.Machine(None)
    m.pf = None  # a stale/unset flag cannot pass by accident
    return m


class PfTests(unittest.TestCase):
    def check(self, tool, m, expected):
        self.assertEqual(m.pf, expected)
        self.assertEqual(m.cond(10, 0), expected)  # jp
        self.assertEqual(m.cond(11, 0), not expected)  # jnp

    def test_add_sub_logic_set_pf_from_result_low_byte(self):
        # PF is even parity of result & 0xff.
        cases = [
            ("flags_add", (1, 2, 64), True),    # 3: two set bits
            ("flags_add", (1, 1, 64), False),   # 2: one set bit
            ("flags_add", (2, 1, 64), True),    # inc 2 -> 3
            ("flags_sub", (3, 1, 64), False),   # 2 (also dec 3 -> 2)
            ("flags_sub", (3, 3, 64), True),    # 0
            ("flags_sub", (0, 1, 64), True),    # neg 1: low byte 0xff
            ("flags_logic", (0xFF, 64), True),  # xor/and/or/test result
            ("flags_logic", (0x0F, 64), True),  # four set bits
            ("flags_logic", (0x01, 64), False),
            ("flags_logic", (0x03, 64), True),
        ]
        for tool in TOOLS:
            for method, args, expected in cases:
                with self.subTest(tool=tool.__name__, method=method, args=args):
                    m = machine(tool)
                    getattr(m, method)(*args)
                    self.check(tool, m, expected)

    def test_adc_sbb_set_pf(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, op="adc"):
                m = machine(tool)
                m.cf = True
                m.flags_adc(1, 1, 64)  # 1 + 1 + carry = 3
                self.check(tool, m, True)
            with self.subTest(tool=tool.__name__, op="sbb"):
                m = machine(tool)
                m.cf = True
                m.flags_sbb(3, 0, 64)  # 3 - 0 - borrow = 2
                self.check(tool, m, False)

    def test_pf_uses_low_byte_only(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # 0x101 has two set bits overall but low byte 0x01: PF=0.
                m = machine(tool)
                m.flags_add(0x100, 1, 64)
                self.check(tool, m, False)
                m = machine(tool)
                m.flags_logic(0x101, 64)
                self.check(tool, m, False)
                # 0x100: low byte 0, PF=1.
                m = machine(tool)
                m.flags_add(0xFF, 1, 64)
                self.check(tool, m, True)
                # Byte-width wrap: 0xff + 1 = 0, PF=1.
                m = machine(tool)
                m.flags_add(0xFF, 1, 8)
                self.check(tool, m, True)


if __name__ == "__main__":
    unittest.main()

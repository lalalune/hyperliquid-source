import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_peer_json_115  # noqa: E402
import transport_registry_map_115  # noqa: E402

TOOLS = (transport_peer_json_115, transport_registry_map_115)


def run(tool, op, width, value, count, cf=False, of=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = value
    machine.cf, machine.of = cf, of
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), ("i", count), width=width))
    return machine


class ShiftFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__, op=op, width=width,
                              value=value, count=count):
                machine = run(tool, op, width, value, count)
                mask = (1 << (8 * width)) - 1
                self.assertEqual(machine.regs[tool.RBX] & mask, result)
                self.assertEqual(machine.cf, cf)
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_shl_carry_last_bit_out_and_of_count_one(self):
        # CF = last bit shifted out; OF (count 1) = MSB(result) xor CF.
        self.check("shl", 1, 0x81, 1, 0x02, True, True)
        self.check("shl", 1, 0x40, 1, 0x80, False, True)
        self.check("shl", 1, 0x01, 1, 0x02, False, False)
        self.check("shl", 1, 0xC0, 2, 0x00, True)
        self.check("shl", 1, 0x80, 2, 0x00, False)
        self.check("shl", 4, 0x80000000, 1, 0x00000000, True, True)
        self.check("shl", 8, 1 << 63, 1, 0, True, True)

    def test_shr_carry_last_bit_out_and_of_count_one(self):
        # CF = last bit shifted out; OF (count 1) = MSB(original).
        self.check("shr", 1, 0x81, 1, 0x40, True, True)
        self.check("shr", 1, 0x01, 1, 0x00, True, False)
        self.check("shr", 1, 0x02, 1, 0x01, False, False)
        self.check("shr", 1, 0x03, 2, 0x00, True)
        self.check("shr", 1, 0x01, 2, 0x00, False)
        self.check("shr", 8, 1, 1, 0, True, False)

    def test_sar_carry_last_bit_out_and_of_count_one(self):
        # CF = last bit shifted out (sign bit once count reaches width);
        # OF (count 1) = 0.
        self.check("sar", 1, 0x81, 1, 0xC0, True, False)
        self.check("sar", 1, 0x80, 1, 0xC0, False, False)
        self.check("sar", 1, 0x03, 2, 0x00, True)
        self.check("sar", 1, 0x80, 31, 0xFF, True)
        self.check("sar", 1, 0x7F, 31, 0x00, False)

    def test_count_at_and_past_width(self):
        self.check("shl", 1, 0x01, 8, 0x00, True)
        self.check("shl", 1, 0xFF, 9, 0x00, False)
        self.check("shr", 1, 0x80, 8, 0x00, True)
        self.check("shr", 1, 0xFF, 9, 0x00, False)

    def test_count_zero_preserves_dest_and_flags(self):
        for tool in TOOLS:
            for op in ("shl", "shr", "sar"):
                with self.subTest(tool=tool.__name__, op=op):
                    machine = run(tool, op, 1, 0x81, 0, cf=True, of=True)
                    self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0x81)
                    self.assertTrue(machine.cf)
                    self.assertTrue(machine.of)


if __name__ == "__main__":
    unittest.main()

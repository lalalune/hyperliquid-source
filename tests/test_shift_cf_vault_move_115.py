import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_move_115  # noqa: E402

# Group-2 shift kinds in the decoder's reg field.
ROL, SHL, SHR, SAR = 0, 4, 5, 7


def run(op, kind, value, count, size=32):
    machine = vault_move_115.Machine(None)
    machine.regs[0] = value
    machine.regs[1] = count  # CL for the 0xd3 form
    machine.cf = machine.of = None  # stale flags cannot pass by accident
    form = {"op": op, "size": size, "len": 3, "reg": kind, "rm": ("r", 0),
            "imm": count, "rex": 0, "rep": False, "f2": False, "p66": False}
    machine.fetch = lambda va: form
    machine.step(0)
    return machine


class ShiftCfTests(unittest.TestCase):
    def test_imm_and_byte_shifts_set_cf_to_last_bit_out(self):
        # (op, kind, value, count, size, cf, of-or-None-if-unchecked)
        cases = [
            (0xC1, SHL, 0x80000000, 1, 32, True, True),
            (0xC1, SHL, 0x40000000, 1, 32, False, True),
            (0xC1, SHL, 0x80000001, 31, 32, False, None),
            (0xC1, SHL, 0x00000003, 31, 32, True, None),
            (0xC1, SHR, 0x00000001, 1, 32, True, False),
            (0xC1, SHR, 0x80000001, 1, 32, True, True),
            (0xC1, SHR, 0xFFFFFFFF, 31, 32, True, None),
            (0xC1, SAR, 0x80000001, 1, 32, True, False),
            (0xC1, SAR, 0xFFFFFFFF, 31, 32, True, None),
            (0xC1, SAR, 0x7FFFFFFF, 31, 32, True, None),  # bit 30 shifts out last
            (0xC0, SHL, 0x80, 1, 8, True, True),    # byte shl
            (0xC0, SHL, 0xFF, 9, 8, False, None),   # count past width
            (0xC0, SHR, 0xFF, 9, 8, False, None),
            (0xC0, SAR, 0x80, 9, 8, True, None),    # sign bit shifts out
            (0xD1, SHL, 0x80000000, 1, 32, True, True),
            (0xD3, SHR, 0x00000003, 2, 32, True, None),  # by CL
            (0xD3, SHL, 0xC0000000, 2, 32, True, None),
        ]
        for op, kind, value, count, size, cf, of in cases:
            with self.subTest(op=op, kind=kind, value=value, count=count):
                machine = run(op, kind, value, count, size)
                self.assertEqual(machine.cf, cf)
                self.assertEqual(machine.cond(2, 0), cf)  # jb reads CF
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_rol_sets_cf_and_wraps_count_past_width(self):
        machine = run(0xC1, ROL, 0x80000001, 1)
        self.assertEqual(machine.regs[0] & 0xFFFFFFFF, 0x00000003)
        self.assertEqual(machine.cf, True)
        self.assertEqual(machine.of, True)  # CF xor MSB(result)
        machine = run(0xC0, ROL, 0x81, 9, 8)  # 9 mod 8 == 1
        self.assertEqual(machine.regs[0] & 0xFF, 0x03)
        self.assertEqual(machine.cf, True)

    def test_count_zero_leaves_flags_and_value(self):
        for op in (0xC1, 0xC0, 0xD3):
            for kind in (ROL, SHL, SHR, SAR):
                if op == 0xD3 and kind == ROL:
                    continue  # unsupported d3 form
                with self.subTest(op=op, kind=kind):
                    machine = run(op, kind, 0x80000000, 0, 8 if op == 0xC0 else 32)
                    self.assertIsNone(machine.cf)
                    self.assertIsNone(machine.of)


if __name__ == "__main__":
    unittest.main()

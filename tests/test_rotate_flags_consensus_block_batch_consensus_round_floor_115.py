import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115  # noqa: E402
import consensus_round_floor_115  # noqa: E402

TOOLS = ((consensus_block_batch_115, ('rol', 'ror')), (consensus_round_floor_115, ('rol', 'ror')))


def run(tool, op, width, value, count, cf=False, of=False, sf=False, zf=False, pf=False, cl=False):
    machine = tool.Machine(None)
    machine.regs[tool.RBX] = value
    machine.cf, machine.of, machine.sf, machine.zf, machine.pf = cf, of, sf, zf, pf
    if cl:  # D2/D3 form: count in CL, operand is ("r", RCX)
        machine.regs[tool.RCX] = count
        operand = ("r", tool.RCX)
    else:
        operand = ("i", count)
    machine.step(tool.Insn(0, 3, op, ("r", tool.RBX), operand, width=width))
    return machine


class RotateFlagTests(unittest.TestCase):
    def check(self, op, width, value, count, result, cf, of=None, cl=False):
        for tool, ops in TOOLS:
            if op not in ops:
                continue
            with self.subTest(tool=tool.__name__, op=op, width=width,
                              value=value, count=count):
                machine = run(tool, op, width, value, count, cl=cl)
                mask = (1 << (8 * width)) - 1
                self.assertEqual(machine.regs[tool.RBX] & mask, result)
                self.assertEqual(machine.cf, cf)
                if of is not None:
                    self.assertEqual(machine.of, of)

    def test_rol_carry_and_overflow_count_one(self):
        # CF = bit rotated into bit 0; OF = MSB(result) xor CF.
        self.check("rol", 1, 0x81, 1, 0x03, True, True)
        self.check("rol", 1, 0x40, 1, 0x80, False, True)
        self.check("rol", 1, 0x01, 1, 0x02, False, False)
        self.check("rol", 2, 0x8001, 1, 0x0003, True, True)
        self.check("rol", 4, 0x80000000, 1, 0x00000001, True, True)
        self.check("rol", 8, 1 << 63, 1, 1, True, True)

    def test_ror_carry_and_overflow_count_one(self):
        # CF = bit rotated into the MSB; OF = MSB(result) xor next bit.
        self.check("ror", 1, 0x01, 1, 0x80, True, True)
        self.check("ror", 1, 0x03, 1, 0x81, True, True)
        self.check("ror", 1, 0x02, 1, 0x01, False, False)
        self.check("ror", 2, 0x0001, 1, 0x8000, True, True)
        self.check("ror", 4, 0x00000001, 1, 0x80000000, True, True)
        self.check("ror", 8, 1, 1, 1 << 63, True, True)

    def test_carry_for_counts_above_one(self):
        self.check("rol", 1, 0xC0, 2, 0x03, True)
        self.check("rol", 1, 0x80, 2, 0x02, False)
        self.check("ror", 1, 0x03, 2, 0xC0, True)
        self.check("ror", 1, 0x01, 2, 0x40, False)

    def test_count_mask_and_full_turns(self):
        # Count is masked to 31 (63 for qword), not to bits - 1: a byte
        # rotate by 8 is a full turn but still sets CF from the result.
        self.check("rol", 1, 0x81, 8, 0x81, True)
        self.check("rol", 1, 0x80, 8, 0x80, False)
        self.check("ror", 1, 0x81, 8, 0x81, True)
        self.check("ror", 1, 0x01, 8, 0x01, False)
        self.check("rol", 2, 0x8001, 16, 0x8001, True)
        self.check("ror", 4, 0x80000001, 31, 0x00000003, False)
        # Count mask is 31 at dword width: 33 & 31 = 1.
        self.check("rol", 4, 0x00000003, 33, 0x00000006, False)
        self.check("rol", 8, 1, 64, 1, False)  # 64 masked to 0 at qword width
        self.check("ror", 8, 1 << 63, 65, 1 << 62, False)

    def test_cl_count_form(self):
        # Count comes from CL, not from the operand tuple: RCX index is 1,
        # so reading row.b[1] would always rotate by 1.
        self.check("rol", 1, 0xC0, 2, 0x03, True, cl=True)
        self.check("ror", 1, 0x03, 2, 0xC0, True, cl=True)
        self.check("rol", 4, 0x80000000, 1, 0x00000001, True, True, cl=True)
        self.check("ror", 8, 1, 65, 1 << 63, True, True, cl=True)  # 65 masked to 1

    def test_count_zero_preserves_dest_and_flags(self):
        for tool, ops in TOOLS:
            for op in ops:
                for count in (0, 32):
                    with self.subTest(tool=tool.__name__, op=op, count=count):
                        machine = run(tool, op, 1, 0x81, count,
                                      cf=True, of=True, sf=True, zf=True, pf=True)
                        self.assertEqual(machine.regs[tool.RBX] & 0xFF, 0x81)
                        self.assertTrue(machine.cf)
                        self.assertTrue(machine.of)
                        self.assertTrue(machine.sf)
                        self.assertTrue(machine.zf)
                        self.assertTrue(machine.pf)

    def test_sf_zf_pf_untouched_by_rotate(self):
        for tool, ops in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = run(tool, "ror", 1, 0x00, 1, sf=True, zf=False, pf=True)
                self.assertTrue(machine.sf)
                self.assertFalse(machine.zf)
                self.assertTrue(machine.pf)


if __name__ == "__main__":
    unittest.main()

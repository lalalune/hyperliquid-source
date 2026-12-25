import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_timed_router_115 as target  # noqa: E402


class ShldByClTests(unittest.TestCase):
    """0F A5 is SHLD r/m, r, CL (Intel SDM); 0F A4 is the imm8 form and
    0F AC/AD are SHRD imm8/CL. Regression: the decoder handled A4/AC/AD
    but rejected A5 as undecodable, although the shld/shrd executor
    already takes the count from CL when target is None (the AD path).
    """

    def run_shld(self, code, regs):
        row = target.decode(lambda va, n: bytes(code) + b"\x90" * 16, 0x1000)
        machine = target.Machine(None)
        for index, value in regs.items():
            machine.regs[index] = value
        machine.step(row)
        return row, machine

    def test_shld_64_by_cl(self):
        # shld rax, rbx, cl with cl=4: (rax << 4) | (rbx >> 60)
        row, m = self.run_shld(
            b"\x48\x0f\xa5\xd8",
            {0: 0x8000000000000001, 3: 0xF000000000000000, 1: 4},
        )
        self.assertEqual(row.op, "shld")
        self.assertEqual(m.regs[0], 0x1F)
        self.assertFalse(m.cf)

    def test_shld_64_cf_and_zf(self):
        # shld rax, rbx, cl with cl=1 shifts the sign bit into CF.
        _, m = self.run_shld(b"\x48\x0f\xa5\xd8", {0: 1 << 63, 3: 0, 1: 1})
        self.assertEqual(m.regs[0], 0)
        self.assertTrue(m.cf)
        self.assertTrue(m.zf)

    def test_shld_32_clears_upper_and_masks_count(self):
        # shld eax, edx, cl; count 36 masks to 4 at 32-bit width.
        _, m = self.run_shld(
            b"\x0f\xa5\xd0", {0: 0xFFFFFFFF80000001, 2: 0xF0000000, 1: 36}
        )
        self.assertEqual(m.regs[0], 0x1F)

    def test_shld_zero_count_keeps_value_clears_upper(self):
        _, m = self.run_shld(
            b"\x0f\xa5\xd0", {0: 0xFFFFFFFF12345678, 2: 0xF, 1: 0}
        )
        self.assertEqual(m.regs[0], 0x12345678)


if __name__ == "__main__":
    unittest.main()

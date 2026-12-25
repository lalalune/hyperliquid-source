import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as target  # noqa: E402


RAX, RCX, RDX = target.RAX, target.RCX, target.RDX
OLD = 0x1122334455667788


class ZeroCountShiftTests(unittest.TestCase):
    def machine(self, count):
        m = target.Machine([], None, {})
        m.pc = 0x1000
        m.setreg(RAX, OLD)
        m.setreg(RCX, count)
        m.setreg(RDX, 0x99)
        m.cf, m.zf, m.sf, m.of = True, False, True, False
        return m

    def run_op(self, name, size, count):
        m = self.machine(count)
        ops = [("r", RAX, size)]
        if name in ("i_shld", "i_shrd"):
            ops.append(("r", RDX, size))
        getattr(m, name)(ops + [("r", RCX, 1)])
        self.assertEqual((m.cf, m.zf, m.sf, m.of), (True, False, True, False), (name, size, count))
        return m.regs[RAX]

    def test_32_bit_destination_is_zero_extended(self):
        for name in ("i_shl", "i_shr", "i_sar", "i_shld", "i_shrd"):
            for count in (0, 32):
                self.assertEqual(self.run_op(name, 4, count), OLD & 0xffffffff, (name, count))

    def test_other_widths_keep_the_register(self):
        for name in ("i_shl", "i_shr", "i_sar"):
            for size in (1, 2, 8):
                self.assertEqual(self.run_op(name, size, 0), OLD, (name, size))


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import node115_blst_modarith_exec as target  # noqa: E402


class BlstModarithParityTests(unittest.TestCase):
    def make_cpu(self):
        m = target.Cpu.__new__(target.Cpu)
        m.cf = m.zf = m.sf = m.of = 0
        m.pf = 0
        return m

    def test_setszf_and_cond_parity_exhaustive_low_byte(self):
        m = self.make_cpu()
        for low in range(256):
            val = 0x1234_5678_9ABC_DE00 | low
            expected = int(bin(low).count("1") % 2 == 0)
            m.setszf(val, 64)
            self.assertEqual(m.pf, expected)
            self.assertIs(m.cond(10), bool(expected))
            self.assertIs(m.cond(11), not bool(expected))

    def test_alu_updates_pf(self):
        m = self.make_cpu()
        m.alu("add", 1, 2, 64)
        self.assertIs(m.cond(10), True)
        m.alu("xor", 0x101, 0, 64)
        self.assertIs(m.cond(10), False)
        self.assertIs(m.cond(11), True)


if __name__ == "__main__":
    unittest.main()

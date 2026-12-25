import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import staking_admission_gate115  # noqa: E402
import staking_listed_set115  # noqa: E402
import staking_membership_request115  # noqa: E402
import staking_snapshot_members115  # noqa: E402

MOD_MAP = {'staking_admission_gate115': staking_admission_gate115, 'staking_listed_set115': staking_listed_set115, 'staking_membership_request115': staking_membership_request115, 'staking_snapshot_members115': staking_snapshot_members115}


def _reader(raw):
    buf = bytes(raw) + b"\x90" * 16
    return lambda va, n: buf[va - 0x1000:va - 0x1000 + n]


class TestX86EmulatorFixes(unittest.TestCase):
    def test_f6_f7_slash1_test_alias(self):
        for name in ('staking_admission_gate115', 'staking_listed_set115', 'staking_membership_request115', 'staking_snapshot_members115'):
            mod = MOD_MAP[name]
            row8 = mod.decode(_reader(b"\xf6\xc8\x5a"), 0x1000)
            self.assertEqual(row8.op, "test", name)
            self.assertEqual(row8.width, 1, name)
            self.assertEqual(row8.b, ("i", 0x5A), name)
            row32 = mod.decode(_reader(b"\xf7\xc8\x78\x56\x34\x12"), 0x1000)
            self.assertEqual(row32.op, "test", name)
            self.assertEqual(row32.width, 4, name)
            self.assertEqual(row32.b, ("i", 0x12345678), name)

    def test_bsf_zero_and_nonzero(self):
        for name in ('staking_admission_gate115', 'staking_listed_set115', 'staking_membership_request115', 'staking_snapshot_members115'):
            mod = MOD_MAP[name]
            row = mod.decode(_reader(b"\x48\x0f\xbc\xc1"), 0x1000)
            self.assertEqual(row.op, "bsf", name)
            m = mod.Machine.__new__(mod.Machine)
            m.intercepts = {}
            m.regs = [0] * 16
            m.regs[0] = 0x1122334455667788
            m.regs[1] = 0
            m.zf = False
            m.step(row)
            self.assertTrue(m.zf, name)
            self.assertEqual(m.regs[0], 0x1122334455667788, name)
            m.regs[1] = 0x40
            m.zf = True
            m.step(row)
            self.assertFalse(m.zf, name)
            self.assertEqual(m.regs[0], 6, name)

if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import fees_credit_caller_115 as M  # noqa: E402


class _DummyImg:
    blob = bytes(64)
    relative_map = {}
    relative = {}

    def offset(self, va):
        return 0


def _step_one(raw, regs, pf_init=False):
    buf = bytes(raw) + b"\x90" * 16
    read = lambda a, n: buf[a - 0x1000:a - 0x1000 + n]
    row = M.decode(read, 0x1000)
    m = M.Machine(_DummyImg())
    m.read_code = read
    m.regs = [0] * 16
    for k, v in regs.items():
        m.regs[k] = v
    m.pf = pf_init
    m.step(row)
    return m


class TestFeesCreditCallerParityFlag(unittest.TestCase):
    def test_set_logic_updates_pf(self):
        m = _step_one(bytes.fromhex("4531c0"), {8: 0xFF}, pf_init=False)
        self.assertTrue(m.pf)
        self.assertTrue(m.condition(10))
        self.assertFalse(m.condition(11))

        m2 = _step_one(bytes.fromhex("83e003"), {0: 1}, pf_init=True)
        self.assertFalse(m2.pf)
        self.assertFalse(m2.condition(10))
        self.assertTrue(m2.condition(11))

        self.assertTrue(_step_one(bytes.fromhex("4885c0"), {0: 0x103}, pf_init=False).pf)
        self.assertFalse(_step_one(bytes.fromhex("4885c0"), {0: 0x107}, pf_init=True).pf)

    def test_add_sub_updates_pf(self):
        self.assertTrue(_step_one(bytes.fromhex("4801c6"), {0: 0x03, 6: 0x100}, pf_init=False).pf)
        self.assertFalse(_step_one(bytes.fromhex("4801c6"), {0: 0x01, 6: 0x100}, pf_init=True).pf)
        self.assertTrue(_step_one(bytes.fromhex("4829fe"), {6: 5, 7: 2}, pf_init=False).pf)
        self.assertFalse(_step_one(bytes.fromhex("4829fe"), {6: 5, 7: 4}, pf_init=True).pf)
        self.assertFalse(_step_one(bytes.fromhex("4839f8"), {0: 7, 7: 6}, pf_init=True).pf)
        self.assertFalse(_step_one(bytes.fromhex("48ffc0"), {0: 0}, pf_init=True).pf)
        self.assertTrue(_step_one(bytes.fromhex("48ffc0"), {0: 2}, pf_init=False).pf)


if __name__ == "__main__":
    unittest.main()

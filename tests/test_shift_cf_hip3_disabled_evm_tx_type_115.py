import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_tx_type_name_codec_115 as tx_type  # noqa: E402
import hip3_disabled_state_codec_115 as hip3  # noqa: E402

MODULES = (hip3, tx_type)


def run_one(module, value, count):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = {n: 0 for n in range(16)}
    machine.regs[0] = value
    machine.xmm = {n: 0 for n in range(16)}
    machine.mem = {}
    machine.zf = machine.sf = True
    machine.cf = machine.of = None
    machine.calls = []
    machine.trace = []
    machine.stubs = {}
    ins = module.Insn(op="shl", size=1, rm=("reg", 0), imm=count, length=1)
    ret = module.Insn(op="ret", size=8, length=1)
    machine.image = types.SimpleNamespace(cache={0: ins, 1: ret})
    machine.run(0)
    return machine


class ByteShlFlagTests(unittest.TestCase):
    def test_shl_one_sets_cf_and_of(self):
        for module in MODULES:
            m = run_one(module, 0x40, 1)
            self.assertEqual(m.regs[0] & 0xFF, 0x80)
            self.assertFalse(m.cf)
            self.assertTrue(m.of)
            m = run_one(module, 0xC0, 1)
            self.assertEqual(m.regs[0] & 0xFF, 0x80)
            self.assertTrue(m.cf)
            self.assertFalse(m.of)

    def test_shl_by_width_keeps_last_bit_out(self):
        for module in MODULES:
            m = run_one(module, 0x01, 8)
            self.assertEqual(m.regs[0] & 0xFF, 0)
            self.assertTrue(m.cf)
            self.assertTrue(m.zf)

    def test_shl_past_width_clears_cf_without_crashing(self):
        # Counts 9..31 used to compute a >> (8 - n): a negative shift.
        for module in MODULES:
            for count in (9, 31):
                m = run_one(module, 0xFF, count)
                self.assertEqual(m.regs[0] & 0xFF, 0)
                self.assertFalse(m.cf)

    def test_count_zero_leaves_flags(self):
        for module in MODULES:
            m = run_one(module, 0x01, 0)
            self.assertEqual(m.regs[0] & 0xFF, 0x01)
            self.assertIsNone(m.cf)
            self.assertIsNone(m.of)
            self.assertTrue(m.sf)
            self.assertTrue(m.zf)


if __name__ == "__main__":
    unittest.main()

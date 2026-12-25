import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import hip3_limits_schema_codec_115 as limits_schema  # noqa: E402
import hip3_subrecord_helpers_115 as subrecord_helpers  # noqa: E402

MODULES = (limits_schema, subrecord_helpers)


def run_one(module, value, count, cf=False, zf=False):
    ins = module.Insn(op="shl", size=1, rm=("reg", 0), imm=count, length=1)
    ret = module.Insn(op="ret", size=8, length=1)
    machine = module.Machine(types.SimpleNamespace(cache={0: ins, 1: ret}, reloc={}), {})
    machine.regs[0] = value
    machine.cf = cf
    machine.zf = zf
    machine.run(0)
    return machine


class ByteShlFlagTests(unittest.TestCase):
    def test_shl_one_sets_cf_from_bit_shifted_out(self):
        for module in MODULES:
            m = run_one(module, 0x80, 1)
            self.assertEqual(m.regs[0] & 0xFF, 0)
            self.assertTrue(m.zf)
            self.assertTrue(m.cf)
            m = run_one(module, 0x40, 1, cf=True)
            self.assertEqual(m.regs[0] & 0xFF, 0x80)
            self.assertFalse(m.zf)
            self.assertFalse(m.cf)

    def test_shl_by_width_keeps_last_bit_out(self):
        for module in MODULES:
            m = run_one(module, 0x01, 8)
            self.assertEqual(m.regs[0] & 0xFF, 0)
            self.assertTrue(m.zf)
            self.assertTrue(m.cf)

    def test_shl_past_width_clears_cf(self):
        for module in MODULES:
            for count in (9, 31):
                m = run_one(module, 0xFF, count, cf=True)
                self.assertEqual(m.regs[0] & 0xFF, 0)
                self.assertTrue(m.zf)
                self.assertFalse(m.cf)

    def test_count_zero_leaves_flags(self):
        for module in MODULES:
            m = run_one(module, 0x01, 0, cf=True, zf=True)
            self.assertEqual(m.regs[0] & 0xFF, 0x01)
            self.assertTrue(m.cf)
            self.assertTrue(m.zf)


if __name__ == "__main__":
    unittest.main()

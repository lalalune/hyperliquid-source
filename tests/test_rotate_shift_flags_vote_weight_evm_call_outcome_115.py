import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_vote_weight_writer_115 as vote  # noqa: E402
import evm_call_outcome_codec_115 as evm  # noqa: E402


def run_one(module, op, value, count, size=4):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = {n: 0 for n in range(16)}
    machine.regs[0] = value
    machine.xmm = {n: 0 for n in range(16)}
    machine.mem = {}
    machine.zf = machine.sf = True
    machine.cf = machine.of = None
    machine.calls = []
    machine.trace = []
    machine.stack_top = module.STACK_TOP
    machine.stubs = {}
    ins = module.Insn(op=op, size=size, rm=("reg", 0), imm=count, length=1)
    ret = module.Insn(op="ret", size=8, length=1)
    machine.image = types.SimpleNamespace(cache={0: ins, 1: ret})
    machine.run(0)
    return machine


class RotateShiftFlagTests(unittest.TestCase):
    def test_rol_sets_cf_of_and_keeps_sf_zf(self):
        m = run_one(vote, "rol", 0x80000000, 1)
        self.assertEqual(m.regs[0], 0x00000001)
        self.assertTrue(m.cf)
        self.assertTrue(m.of)
        self.assertTrue(m.sf)
        self.assertTrue(m.zf)

    def test_rol_count_32_masks_to_zero_and_leaves_flags(self):
        # x86 masks the count to 5 bits for a 32-bit operand, so
        # rol by 32 is a masked count of 0: value and flags unchanged.
        m = run_one(vote, "rol", 0x00000001, 32)
        self.assertEqual(m.regs[0], 0x00000001)
        self.assertIsNone(m.cf)
        self.assertIsNone(m.of)

    def test_shl_shr_set_cf_and_of(self):
        m = run_one(vote, "shl", 0x40000000, 1)
        self.assertEqual(m.regs[0], 0x80000000)
        self.assertFalse(m.cf)
        self.assertTrue(m.of)
        m = run_one(vote, "shr", 0x80000001, 1)
        self.assertEqual(m.regs[0], 0x40000000)
        self.assertTrue(m.cf)
        self.assertTrue(m.of)

    def test_byte_shl_cf_of_and_wide_count(self):
        m = run_one(evm, "shl", 0x40, 1, size=1)
        self.assertEqual(m.regs[0] & 0xFF, 0x80)
        self.assertFalse(m.cf)
        self.assertTrue(m.of)
        m = run_one(evm, "shl", 0x01, 8, size=1)
        self.assertEqual(m.regs[0] & 0xFF, 0)
        self.assertTrue(m.cf)
        # Count past the byte width: CF is 0, not a negative shift.
        m = run_one(evm, "shl", 0xFF, 9, size=1)
        self.assertEqual(m.regs[0] & 0xFF, 0)
        self.assertFalse(m.cf)

    def test_count_zero_leaves_flags(self):
        for module, op, size in ((vote, "rol", 4), (evm, "shl", 1)):
            m = run_one(module, op, 0x01, 0, size=size)
            self.assertIsNone(m.cf)
            self.assertIsNone(m.of)


if __name__ == "__main__":
    unittest.main()

import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re009_indexed_artifact_content_115  # noqa: E402
import risk_outcome_kind_codec_115  # noqa: E402

MODULES = (re009_indexed_artifact_content_115, risk_outcome_kind_codec_115)


class IncDecOverflowFlagTests(unittest.TestCase):
    def run_op(self, module, op, value, size=4, cf=True, of_preset=True):
        machine = module.Machine.__new__(module.Machine)
        machine.image = module.Image.__new__(module.Image)
        machine.stubs = {}
        machine.inline = frozenset()
        machine.entered = []
        machine.regs = {n: 0 for n in range(16)}
        machine.regs[0] = value
        machine.xmm = {n: 0 for n in range(16)}
        machine.mem = {}
        machine.zf = machine.sf = False
        machine.cf = cf
        machine.of = of_preset
        machine.calls = []
        machine.trace = []
        seq = [
            module.Insn(va=0x1000, length=2, raw=b"\xff\xc0", op=op,
                        w=size == 8, size=size, rm=("reg", 0)),
            module.Insn(va=0x1002, length=1, raw=b"\xc3", op="ret",
                        w=False, size=8),
        ]
        original = module.decode
        module.decode = lambda image, va: seq.pop(0)
        try:
            machine.run(0x1000)
        finally:
            module.decode = original
        return machine

    def test_inc_sets_of_only_at_int_max_and_preserves_cf(self):
        for module in MODULES:
            cases = [(0x7FFFFFFF, True), (0x7FFFFFFE, False),
                     (0xFFFFFFFF, False), (0, False)]
            for value, of in cases:
                with self.subTest(module=module.__name__, value=value):
                    machine = self.run_op(module, "inc", value,
                                          of_preset=not of)
                    self.assertEqual(machine.of, of)
                    self.assertTrue(machine.cf)

    def test_dec_sets_of_only_at_int_min_and_preserves_cf(self):
        for module in MODULES:
            cases = [(0x80000000, True), (0x80000001, False),
                     (0, False), (1, False)]
            for value, of in cases:
                with self.subTest(module=module.__name__, value=value):
                    machine = self.run_op(module, "dec", value, cf=False,
                                          of_preset=not of)
                    self.assertEqual(machine.of, of)
                    self.assertFalse(machine.cf)

    def test_byte_width_overflow(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                self.assertTrue(self.run_op(
                    module, "inc", 0x7F, size=1, of_preset=False).of)
                self.assertFalse(self.run_op(
                    module, "inc", 0xFF, size=1, of_preset=True).of)
                self.assertTrue(self.run_op(
                    module, "dec", 0x80, size=1, of_preset=False).of)
                self.assertFalse(self.run_op(
                    module, "dec", 0x00, size=1, of_preset=True).of)


if __name__ == "__main__":
    unittest.main()

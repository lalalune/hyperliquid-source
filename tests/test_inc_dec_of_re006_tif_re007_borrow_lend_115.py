import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re006_tif_codec_115  # noqa: E402
import re007_borrow_lend_codec_115  # noqa: E402

MODULES = (re006_tif_codec_115, re007_borrow_lend_codec_115)


class IncDecOverflowFlagTests(unittest.TestCase):
    def run_op(self, module, op, value, size=4, cf=True, of=None):
        machine = module.Machine.__new__(module.Machine)
        machine.image = None
        machine.stubs = {}
        machine.regs = {n: 0 for n in range(16)}
        machine.regs[0] = value
        machine.xmm = {n: 0 for n in range(16)}
        machine.mem = {}
        machine.zf = machine.sf = False
        machine.cf = cf
        machine.of = of
        machine.calls = []
        machine.trace = []
        seq = [
            module.Insn(va=0x1000, length=2, raw=b"", op=op, size=size,
                        rm=("reg", 0)),
            module.Insn(va=0x1002, length=1, raw=b"", op="ret", size=8),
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
                    machine = self.run_op(module, "inc", value)
                    self.assertEqual(machine.of, of)
                    self.assertTrue(machine.cf)

    def test_dec_sets_of_only_at_int_min_and_preserves_cf(self):
        for module in MODULES:
            cases = [(0x80000000, True), (0x80000001, False),
                     (0, False), (1, False)]
            for value, of in cases:
                with self.subTest(module=module.__name__, value=value):
                    machine = self.run_op(module, "dec", value, cf=False)
                    self.assertEqual(machine.of, of)
                    self.assertFalse(machine.cf)

    def test_byte_width_overflow(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                self.assertTrue(self.run_op(module, "inc", 0x7F, size=1).of)
                self.assertFalse(self.run_op(module, "inc", 0xFF, size=1).of)
                self.assertTrue(self.run_op(module, "dec", 0x80, size=1).of)
                self.assertFalse(self.run_op(module, "dec", 0x00, size=1).of)


if __name__ == "__main__":
    unittest.main()

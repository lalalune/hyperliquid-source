import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('open_order_threshold_115'), load('fees_credit_distribution_115')]


def run_shift(mod, op, value, count, width=8):
    insns = [mod.Insn(0x1000, 3, op, (('r', 0, width), ('i', count)), width, b''),
             mod.Insn(0x1003, 1, 'ret', (), 64, b'')]
    machine = mod.Machine(None, insns)
    machine.regs[0] = value
    machine.cf = machine.of = machine.zf = machine.sf = machine.pf = None
    machine.run(0x1000)
    return machine


class ShiftFlags(unittest.TestCase):
    def test_count_one_cf_of(self):
        cases = [('shl', 0x81, 0x02, True, True), ('shl', 0x40, 0x80, False, True),
                 ('shr', 0x81, 0x40, True, True), ('sar', 0x81, 0xc0, True, False)]
        for mod in MODULES:
            for op, value, res, cf, of in cases:
                with self.subTest(mod=mod.__name__, op=op, value=value):
                    m = run_shift(mod, op, value, 1)
                    self.assertEqual((m.regs[0] & 0xff, m.cf, m.of), (res, cf, of))

    def test_count_past_width(self):
        for mod in MODULES:
            m = run_shift(mod, 'shr', 0x80, 9)
            self.assertEqual((m.regs[0] & 0xff, m.cf, m.zf, m.pf), (0, False, True, True))
            m = run_shift(mod, 'sar', 0x80, 9)
            self.assertEqual((m.regs[0] & 0xff, m.cf, m.sf), (0xff, True, True))
            m = run_shift(mod, 'shl', 0xff, 9)
            self.assertEqual((m.regs[0] & 0xff, m.cf), (0, False))

    def test_count_masked_to_five_bits_below_64(self):
        for mod in MODULES:
            m = run_shift(mod, 'shl', 1, 33, width=32)
            self.assertEqual((m.regs[0], m.cf), (2, False))

    def test_count_zero_leaves_flags(self):
        for mod in MODULES:
            m = run_shift(mod, 'shl', 0x1234, 0, width=64)
            self.assertEqual(m.regs[0], 0x1234)
            self.assertEqual((m.cf, m.of, m.zf, m.sf, m.pf), (None,) * 5)


if __name__ == '__main__':
    unittest.main()

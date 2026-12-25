import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class ShiftFlagsTest(unittest.TestCase):
    def run_shift(self, mod, op, val, n, cf=False, zf=False, sf=False, of=False):
        ins = [mod.Insn(0x1000, 3, op, (('r', 0, 64), ('i', n)), 64, b''),
               mod.Insn(0x1003, 1, 'ret', (), 64, b'')]
        mac = mod.Machine(None, ins)
        mac.regs[0] = val
        mac.cf, mac.zf, mac.sf, mac.of = cf, zf, sf, of
        mac.run(0x1000)
        return mac

    def check(self, mod):
        m = self.run_shift(mod, 'shl', 1 << 63, 1)
        self.assertEqual((m.regs[0], m.cf, m.zf, m.of), (0, True, True, True))
        m = self.run_shift(mod, 'shl', 0x4000_0000_0000_0000, 1)
        self.assertEqual((m.cf, m.sf, m.of), (False, True, True))
        m = self.run_shift(mod, 'shr', 1, 1)
        self.assertEqual((m.regs[0], m.cf, m.of), (0, True, False))
        m = self.run_shift(mod, 'shr', 1 << 63, 1)
        self.assertEqual((m.cf, m.of), (False, True))
        m = self.run_shift(mod, 'sar', (1 << 64) - 3, 1)
        self.assertEqual((m.regs[0], m.cf, m.of), ((1 << 64) - 2, True, False))
        m = self.run_shift(mod, 'shl', 5, 0, cf=True, zf=True, sf=False, of=True)
        self.assertEqual((m.regs[0], m.cf, m.zf, m.sf, m.of), (5, True, True, False, True))

    def test_ledger_maps(self):
        self.check(load('ledger_maps_115'))

    def test_ledger_push(self):
        self.check(load('ledger_push_115'))


if __name__ == '__main__':
    unittest.main()

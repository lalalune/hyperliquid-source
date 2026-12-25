import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / f'{name}.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class RotateFlagsTest(unittest.TestCase):
    def run_rol(self, mod, width, val, n, cf=False, of=False, zf=False, sf=False, pf=False):
        ins = [mod.Insn(0x1000, 3, 'rol', (('r', 0, width), ('i', n)), width, b''),
               mod.Insn(0x1003, 1, 'ret', (), width, b'')]
        mac = mod.Machine(None, ins)
        mac.regs[0] = val
        mac.cf, mac.of, mac.zf, mac.sf, mac.pf = cf, of, zf, sf, pf
        mac.run(0x1000)
        return mac

    def check(self, mod):
        # Count 1: CF is the bit rotated into bit 0, OF = MSB(result) xor CF.
        m = self.run_rol(mod, 8, 0x81, 1)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x03, True, True))
        m = self.run_rol(mod, 8, 0x40, 1, of=False)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x80, False, True))
        m = self.run_rol(mod, 8, 0x01, 1, of=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x02, False, False))
        m = self.run_rol(mod, 64, 1 << 63, 1)
        self.assertEqual((m.regs[0], m.cf, m.of), (1, True, True))
        # A full turn is not count zero: the masked count (8) is nonzero,
        # so CF still comes from the result even though the value is unchanged.
        m = self.run_rol(mod, 8, 0x81, 8, cf=False)
        self.assertEqual((m.regs[0] & 0xFF, m.cf), (0x81, True))
        m = self.run_rol(mod, 8, 0x80, 8, cf=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf), (0x80, False))
        m = self.run_rol(mod, 16, 0x8001, 16, cf=False)
        self.assertEqual((m.regs[0] & 0xFFFF, m.cf), (0x8001, True))
        # Count zero (after masking) leaves the destination and flags alone.
        m = self.run_rol(mod, 8, 0x81, 0, cf=True, of=True, zf=True, sf=True, pf=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of, m.zf, m.sf, m.pf),
                         (0x81, True, True, True, True, True))
        m = self.run_rol(mod, 8, 0x81, 32, cf=True, of=True)
        self.assertEqual((m.regs[0] & 0xFF, m.cf, m.of), (0x81, True, True))
        # SF/ZF/PF are not affected by rotates.
        m = self.run_rol(mod, 8, 0x00, 1, zf=False, sf=True, pf=True)
        self.assertEqual((m.zf, m.sf, m.pf), (False, True, True))

    def test_ledger_maps(self):
        self.check(load('ledger_maps_115'))

    def test_ledger_push(self):
        self.check(load('ledger_push_115'))


if __name__ == '__main__':
    unittest.main()
